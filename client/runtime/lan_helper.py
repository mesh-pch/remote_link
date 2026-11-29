"""Narrow Linux privileged helper for this retained two-PC acceptance test.

Own UID-only NAT hook, no default routes, VPN edits, alias IPs or Docker helper.
Server-signed LAN grant + enrolled-device proof are required. Hot renewal only
updates a deadline; it never flushes/reinstalls rules or disconnects streams.
"""
import collections
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from authorization import verify
from credentials import canonical
from identity import public_key

DOMAIN = b'Remote-Link/Local-LAN-Helper/v1\0'


def proof_payload(value):
    return canonical({key: val for key, val in value.items() if key != 'proof'}, DOMAIN)


def sign(device, value):
    value = dict(value, nonce=os.urandom(16).hex(), timestamp=int(time.time()))
    value['proof'] = device.key.sign(proof_payload(value)).hex()
    return value


def load_config(path):
    path = Path(path)
    info = path.lstat()
    if not path.is_file() or path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError('权限助手配置必须由 root 持有、权限 0600')
    value = json.loads(path.read_text())
    if set(value) != {'uid', 'device_id', 'device_key', 'authority'} or \
            type(value['uid']) is not int or value['uid'] < 1000 or \
            not isinstance(value['device_id'], str) or not re.fullmatch(r'[0-9]{9}', value['device_id']) or \
            not public_key(value['device_key']) or not public_key(value['authority']):
        raise ValueError('权限助手的固定设备身份无效')
    return value


def loopback_listener(port, uid, pid):
    """Kernel-verified caller UID and an actual UID-owned loopback listener.

    Do not grant this daemon CAP_SYS_PTRACE just to inspect other processes'
    private FDs. Device proof is mandatory independently of local ownership.
    """
    status = (Path('/proc') / str(pid) / 'status').read_text().splitlines()
    row = next((line for line in status if line.startswith('Uid:')), '')
    if not row or int(row.split()[1]) != uid:
        return False
    for line in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        fields = line.split()
        if fields[1] == f'0100007F:{port:04X}' and fields[3] == '0A' and int(fields[7]) == uid:
            return True
    return False


def local_networks():
    rows = json.loads(subprocess.check_output(['/usr/sbin/ip', '-j', '-4', 'addr', 'show'],
                                             text=True, timeout=3))
    return [ipaddress.ip_network(f"{item['local']}/{item['prefixlen']}", strict=False)
            for row in rows for item in row.get('addr_info', []) if item.get('family') == 'inet']


def publish_socket(server, path, uid):
    """Apply private permissions while root still owns the new inode.

    The service deliberately has CAP_CHOWN, not CAP_FOWNER. Chown followed
    by chmod would require the latter and crash this least-privilege service.
    Nothing listens until the private inode has its final desktop owner.
    """
    if type(uid) is not int or uid < 1000:
        raise ValueError('权限助手只允许登记的桌面用户')
    server.bind(str(path))
    os.chmod(path, 0o600)
    os.chown(path, uid, -1)


class Rules:
    def __init__(self, config, command=None):
        self.uid = int(config['uid'])
        self.chain = 'RLT_' + str(config['uid']) + '_' + config['device_id']
        self.nft_table = 'rlt_' + str(config['uid']) + '_' + config['device_id']
        self.hook = ('-p', 'tcp', '-m', 'owner', '--uid-owner', str(config['uid']),
                     '-m', 'comment', '--comment', 'remote-link-test:' + config['device_id'], '-j', self.chain)
        self.command = command or self.execute
        self.use_custom_command = command is not None

    @staticmethod
    def execute(*args, check=True):
        return subprocess.run(['/usr/sbin/iptables', '-w', '2', '-t', 'nat', *args], check=check,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})

    def _nft(self, script, check=True):
        if self.use_custom_command or not Path('/usr/sbin/nft').is_file():
            return
        subprocess.run(['/usr/sbin/nft', '-f', '-'], input=script.encode(), check=check,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})

    def start(self, port, nets):
        # Populate BEFORE attaching our hook. Never touch another chain or
        # allow an existing similarly named chain to become our responsibility.
        self.command('-N', self.chain)
        try:
            for net in nets:
                self.command('-A', self.chain, '-p', 'tcp', '-d', net, '-j', 'REDIRECT', '--to-ports', str(port))
            self.command('-I', 'OUTPUT', '1', *self.hook)
            # Preempt transparent-proxy dstnat (-100) / TUN hooks so authorized
            # LAN subnets reach our loopback proxy instead of Mihomo/utun.
            cidrs = ', '.join(str(ipaddress.ip_network(n)) for n in nets)
            self._nft(
                f'table ip {self.nft_table} {{\n'
                f'  chain output {{\n'
                f'    type nat hook output priority -150; policy accept;\n'
                f'    meta skuid {self.uid} ip protocol tcp ip daddr {{ {cidrs} }} redirect to :{int(port)}\n'
                f'  }}\n'
                f'}}\n'
            )
        except BaseException:
            self.stop()
            raise

    def stop(self):
        # Remove only the exact UID/comment hook that this helper owns. There
        # is intentionally no global -F, route/rule mutation or conntrack flush.
        if not self.use_custom_command and Path('/usr/sbin/nft').is_file():
            subprocess.run(['/usr/sbin/nft', 'delete', 'table', 'ip', self.nft_table], check=False,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        self.command('-D', 'OUTPUT', *self.hook, check=False)
        self.command('-F', self.chain, check=False)
        self.command('-X', self.chain, check=False)


class Helper:
    def __init__(self, config, rules, excluded, listener=loopback_listener,
                 wall=time.time, clock=time.monotonic):
        self.config, self.rules, self.excluded, self.listener = config, rules, excluded, listener
        self.wall, self.clock = wall, clock
        self.active = None
        self.seen = 0
        self.nonces = collections.OrderedDict()

    def authorize(self, value, uid):
        if uid != self.config['uid'] or not isinstance(value, dict):
            raise ValueError('不是本机登记代理')
        nonce, stamp, signature = value.get('nonce'), value.get('timestamp'), value.get('proof')
        if not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{32}', nonce) or type(stamp) is not int or \
                abs(self.wall() - stamp) > 60 or not isinstance(signature, str) or not re.fullmatch(r'[a-f0-9]{128}', signature):
            raise ValueError('权限助手请求证明无效')
        while self.nonces and next(iter(self.nonces.values())) <= self.clock():
            self.nonces.popitem(last=False)
        if nonce in self.nonces or len(self.nonces) >= 1024:
            raise ValueError('权限助手请求重复或过多')
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.config['device_key'])).verify(
                bytes.fromhex(signature), proof_payload(value))
        except InvalidSignature:
            raise ValueError('权限助手设备签名无效') from None
        self.nonces[nonce] = self.clock() + 121

    def dispatch(self, value, uid, pid):
        self.authorize(value, uid)
        op = value.get('op')
        if op == 'stop':
            self.stop()
            return {'ok': True, 'active': False}
        if op == 'status':
            self.tick()
            return {'ok': True, 'active': self.active is not None}
        if op not in ('start', 'renew'):
            raise ValueError('权限助手操作无效')
        claims = verify(value.get('authorization'), self.config['authority'], self.wall())
        if claims['mode'] != 'lan' or claims['source_id'] != self.config['device_id'] or \
                claims['source_key'] != self.config['device_key'] or not claims['networks'] or \
                any(ipaddress.ip_network(net).overlaps(blocked)
                    for net in claims['networks'] for blocked in self.excluded):
            raise ValueError('授权不属于本机，或与本机／VPN 网段重叠')
        port = value.get('port')
        if type(port) is not int or not 1024 <= port <= 65535 or not self.listener(port, uid, pid):
            raise ValueError('内网代理不是本机登记用户的回环监听')
        if op == 'start':
            if self.active is not None:
                raise ValueError('已有内网连接，拒绝覆盖')
            self.rules.start(port, claims['networks'])
            self.active = {'lease': claims['lease'], 'port': port, 'pid': pid, 'claims': claims}
        else:
            if self.active is None or self.active['lease'] != claims['lease'] or self.active['port'] != port or \
                    self.active['pid'] != pid or claims['epoch'] < self.active['claims']['epoch']:
                raise ValueError('不属于当前内网连接的续期')
            previous = self.active['claims']
            immutable = set(previous) - {'epoch', 'issued_at', 'expires_at'}
            if any(previous[key] != claims[key] for key in immutable) or \
                    claims['issued_at'] < previous['issued_at'] or \
                    (claims['epoch'] == previous['epoch'] and previous != claims):
                raise ValueError('续期不能改变设备身份、网段或回退有效期')
            # No kernel operation whatsoever on renewal. In particular, no
            # listener replacement, conntrack reset or rule reinstall.
            self.active['claims'] = claims
        self.seen = self.clock()
        return {'ok': True, 'active': True}

    def tick(self):
        if self.active and (self.active['claims']['expires_at'] <= self.wall() or self.clock() - self.seen >= 10):
            self.stop()

    def stop(self):
        if self.active is not None:
            self.rules.stop()
            self.active = None


def run(config_path, cleanup=False):
    if os.getuid() != 0 or Path('/.dockerenv').exists():
        raise ValueError('独立实机权限助手必须由 root 运行，不能在 Docker 中使用')
    cfg = load_config(config_path)
    rules = Rules(cfg)
    if cleanup:
        rules.stop()
        return
    helper = Helper(cfg, rules, local_networks())
    directory = Path('/run/remote-link-test')
    directory.mkdir(mode=0o755, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o022:
        raise ValueError('权限助手 socket 目录不安全')
    path = directory / f"net-{cfg['uid']}.sock"
    if path.exists():
        if path.is_symlink() or not path.is_socket() or path.stat().st_uid != cfg['uid']:
            raise ValueError('拒绝替换未知权限助手 socket')
        path.unlink()
    stopped = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopped.set())
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        publish_socket(server, path, cfg['uid'])
        server.listen(4)
        server.settimeout(0.5)
        try:
            while not stopped.is_set():
                helper.tick()
                try:
                    stream, _address = server.accept()
                except TimeoutError:
                    continue
                with stream:
                    try:
                        pid, uid, _gid = struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                        if uid != cfg['uid']:
                            raise ValueError('未知调用者')
                        # Absolute two-second deadline for this single request.
                        from remote import exact
                        deadline = time.monotonic() + 2
                        size = struct.unpack('!I', exact(stream, 4, deadline))[0]
                        if not 0 < size <= 8192:
                            raise ValueError('请求大小无效')
                        value = json.loads(exact(stream, size, deadline))
                        result = helper.dispatch(value, uid, pid)
                    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
                        result = {'ok': False, 'error': '独立内网权限助手拒绝本次请求'}
                    encoded = json.dumps(result).encode()
                    try:
                        stream.sendall(struct.pack('!I', len(encoded)) + encoded)
                    except OSError:
                        pass
        finally:
            helper.stop()
            path.unlink(missing_ok=True)
