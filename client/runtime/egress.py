"""Mark only this client's already physically-bound sockets through local IPC.

The GUI/agent stays unprivileged. The helper receives a duplicate descriptor,
never application bytes or a private key. No unbound/relay fallback exists.
"""
import array
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import time

DOMAIN = b'Remote-Link/Own-Socket-Egress/v1\0'
MAX_REQUEST = 2048


def payload(value):
    return DOMAIN + json.dumps({k: v for k, v in value.items() if k != 'proof'},
                               sort_keys=True, separators=(',', ':')).encode()


def socket_path(uid=None):
    return Path('/run/remote-link-egress') / ('egress-' + str(os.getuid() if uid is None else uid) + '.sock')


class OwnSocketEgress:
    def __init__(self, state):
        self.state = Path(state)
        self.device = None

    def prepare(self, stream, interface, kind, destination):
        path = socket_path()
        required = self.state / 'egress-required.json'
        if not path.exists() and not path.is_symlink():
            if required.exists() or required.is_symlink():
                raise OSError(errno.ECONNREFUSED, '本软件的物理出站组件未运行；禁止借用代理')
            return  # Existing non-proxy installs retain their bound socket.
        info, parent = path.lstat(), path.parent.lstat()
        if path.is_symlink() or not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or \
                info.st_mode & 0o077 or path.parent.is_symlink() or parent.st_uid != 0 or parent.st_mode & 0o022:
            raise OSError('本软件物理出站组件的权限无效')
        if self.device is None:
            from identity import Identity
            self.device = Identity(self.state / 'device.ed25519')
        request = {'version': 1, 'nic': interface['name'], 'host': interface['host'], 'kind': kind,
                   'destination': list(destination) if destination is not None else None,
                   'inode': os.fstat(stream.fileno()).st_ino,
                   'nonce': secrets.token_hex(16), 'timestamp': int(time.time())}
        request['proof'] = self.device.key.sign(payload(request)).hex()
        data = json.dumps(request, separators=(',', ':')).encode()
        if len(data) > MAX_REQUEST:
            raise ValueError('物理出站请求过大')
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control:
            control.settimeout(8)
            control.connect(str(path))
            if struct.unpack('3i', control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] != 0:
                raise OSError('物理出站组件身份不符')
            rights = array.array('i', [stream.fileno()])
            if control.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)]) != len(data):
                raise OSError('物理出站请求不完整')
            reply = control.recv(1025)
            if len(reply) > 1024:
                raise OSError('物理出站响应过大')
            result = json.loads(reply)
        if not isinstance(result, dict):
            raise OSError('物理出站响应无效')
        mark = result.get('mark')
        if result.get('ok') is not True or type(mark) is not int or not 0 <= mark <= 0xffffffff or \
                result.get('request') != hashlib.sha256(data).hexdigest() or \
                stream.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) & 0xffffffff != mark or \
                stream.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 256).rstrip(b'\0') != interface['name'].encode() or \
                stream.getsockname()[0] != interface['host']:
            raise OSError('物理出站验证失败；禁止借用VPN')
