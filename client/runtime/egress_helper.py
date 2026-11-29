"""Root-owned, narrow same-device socket marking service. No network edits.

Only receives one AF_INET TCP/UDP descriptor already owned by the registered
desktop UID, bound to an UP hardware NIC and its source address, with no peer
or listener. Requires kernel UID plus a fresh device-key proof including the
socket inode. Does not open remote connections, run caller commands, create
raw sockets, read application data, or export privileged descriptors.
"""
import array
import collections
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from egress import MAX_REQUEST, payload, socket_path
from egress_policy import Policy
from identity import public_key


def load_config(path):
    path = Path(path)
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 4096:
        raise ValueError('出站组件配置权限无效')
    value = json.loads(path.read_bytes())
    if set(value) != {'uid', 'device_key', 'server_ip'} or type(value['uid']) is not int or \
            value['uid'] < 1000 or not public_key(value['device_key']):
        raise ValueError('出站组件固定身份无效')
    host = ipaddress.IPv4Address(value['server_ip'])
    if host.is_loopback or host.is_unspecified or host.is_multicast or host.is_link_local:
        raise ValueError('出站组件服务地址无效')
    return value


def receive_descriptor(stream):
    descriptors = []
    try:
        data, ancillary, flags, _ = stream.recvmsg(MAX_REQUEST + 1, socket.CMSG_SPACE(16 * 4), socket.MSG_CMSG_CLOEXEC)
        malformed = False
        for level, kind, raw in ancillary:
            if (level, kind) != (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                malformed = True
                continue
            values = array.array('i')
            if len(raw) % values.itemsize:
                malformed = True
            values.frombytes(raw[:len(raw) - len(raw) % values.itemsize])
            descriptors.extend(values)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or malformed or not 0 < len(data) <= MAX_REQUEST or len(descriptors) != 1:
            raise ValueError('出站请求或文件描述符无效')
        return data, descriptors.pop()
    finally:
        for fd in descriptors:
            os.close(fd)


class Helper:
    def __init__(self, config, policy=None, wall=time.time, clock=time.monotonic):
        self.config, self.policy = config, policy or Policy(uid=config['uid'])
        self.wall, self.clock = wall, clock
        self.nonces = collections.OrderedDict()
        self.calls = collections.deque()

    def authorize(self, value, uid):
        expected = {'version', 'nic', 'host', 'kind', 'destination', 'inode', 'nonce', 'timestamp', 'proof'}
        if uid != self.config['uid'] or not isinstance(value, dict) or set(value) != expected or \
                type(value['version']) is not int or value['version'] != 1 or value['kind'] not in ('tcp', 'udp') or \
                not isinstance(value['nic'], str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value['nic']) or \
                not isinstance(value['host'], str) or type(value['inode']) is not int or value['inode'] <= 0 or \
                not isinstance(value['nonce'], str) or not re.fullmatch(r'[0-9a-f]{32}', value['nonce']) or \
                type(value['timestamp']) is not int or abs(self.wall() - value['timestamp']) > 30 or \
                not isinstance(value['proof'], str) or not re.fullmatch(r'[0-9a-f]{128}', value['proof']):
            raise ValueError('出站请求身份无效')
        ipaddress.IPv4Address(value['host'])
        target = value['destination']
        if value['kind'] == 'udp':
            if target is not None:
                raise ValueError('UDP必须由已授权P2P层选择对端')
        else:
            if not isinstance(target, list) or len(target) != 2 or not isinstance(target[0], str) or \
                    type(target[1]) is not int or not 1 <= target[1] <= 65535:
                raise ValueError('TCP目的地址无效')
            address = ipaddress.IPv4Address(target[0])
            if address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast:
                raise ValueError('不接受回环或特殊目的地址')
        while self.nonces and next(iter(self.nonces.values())) <= self.clock():
            self.nonces.popitem(last=False)
        while self.calls and self.calls[0] <= self.clock() - 1:
            self.calls.popleft()
        if value['nonce'] in self.nonces or len(self.nonces) >= 4096 or len(self.calls) >= 32:
            raise ValueError('重复或过量的出站请求')
        self.calls.append(self.clock())
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.config['device_key'])).verify(
                bytes.fromhex(value['proof']), payload(value))
        except InvalidSignature:
            raise ValueError('出站请求设备签名无效') from None
        self.nonces[value['nonce']] = self.clock() + 61

    def prepare(self, value, uid, stream):
        self.authorize(value, uid)
        info = os.fstat(stream.fileno())
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_ino != value['inode'] or \
                stream.family != socket.AF_INET or \
                stream.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != (socket.SOCK_STREAM if value['kind'] == 'tcp' else socket.SOCK_DGRAM) or \
                stream.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0 or \
                stream.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) != 0 or \
                stream.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 256).rstrip(b'\0') != value['nic'].encode():
            raise ValueError('只允许本设备未连接、已物理绑定的普通socket')
        local = stream.getsockname()
        if local[0] != value['host'] or not 1024 <= local[1] <= 65535:
            raise ValueError('socket源地址或端口无效')
        try:
            stream.getpeername()
        except OSError as error:
            import errno
            if error.errno != errno.ENOTCONN:
                raise ValueError('socket状态无法确认') from None
        else:
            raise ValueError('不能修改已建立的连接')
        target = value['destination'][0] if value['kind'] == 'tcp' else self.config['server_ip']
        mark = self.policy.select(value['nic'], value['host'], target)
        # This is the ONLY privileged mutation: one caller-owned socket.
        # No global hooks/rules/routes or another application's descriptors.
        if mark:
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, struct.pack('=I', mark))
        if stream.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) & 0xffffffff != mark:
            raise ValueError('socket出站标记未生效')
        return mark


def run(path):
    if os.getuid() != 0:
        raise ValueError('独立出站组件必须由系统服务运行')
    config = load_config(path)
    target = socket_path(config['uid'])
    target.parent.mkdir(mode=0o755, exist_ok=True)
    parent = target.parent.lstat()
    if target.parent.is_symlink() or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise ValueError('出站组件目录无效')
    if target.exists() or target.is_symlink():
        old = target.lstat()
        if target.is_symlink() or not stat.S_ISSOCK(old.st_mode) or old.st_uid != config['uid']:
            raise ValueError('拒绝替换未知出站socket')
        target.unlink()
    stopped = False
    def stop(*_args):
        nonlocal stopped
        stopped = True
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    helper = Helper(config)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
        server.bind(str(target))
        os.chmod(target, 0o600)
        os.chown(target, config['uid'], -1)
        server.listen(8)
        server.settimeout(.5)
        try:
            while not stopped:
                try:
                    control, _ = server.accept()
                except TimeoutError:
                    continue
                with control:
                    control.settimeout(2)
                    fd = None
                    try:
                        _pid, uid, _gid = struct.unpack('3i', control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                        if uid != config['uid']:
                            raise ValueError('不是本安装的桌面用户')
                        data, fd = receive_descriptor(control)
                        value = json.loads(data)
                        with socket.socket(fileno=fd) as stream:
                            fd = None
                            mark = helper.prepare(value, uid, stream)
                        result = {'ok': True, 'mark': mark, 'request': hashlib.sha256(data).hexdigest()}
                    except (ValueError, OSError, KeyError, TypeError):
                        result = {'ok': False, 'error': '本软件出站组件拒绝请求；不会改动VPN或回退代理'}
                    finally:
                        if fd is not None:
                            os.close(fd)
                    with contextlib.suppress(OSError):
                        control.send(json.dumps(result).encode())
        finally:
            target.unlink(missing_ok=True)
