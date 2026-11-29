"""Private, explicit Linux test configuration; not shipping product settings."""
import ipaddress
import errno
import json
import os
import subprocess
import ssl
from pathlib import Path


def load(path):
    path = Path(path).absolute()
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError('测试配置必须是权限 0600 的普通文件')
    value = json.loads(path.read_text())
    ipaddress.IPv4Address(value['server_ip'])
    value['directory'] = str(path.parent)
    return value


def interface(server_ip):
    ipaddress.IPv4Address(server_ip)
    addresses = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show', 'table', 'main'], text=True))
    try:
        chosen = json.loads(subprocess.check_output(
            ['ip', '-j', '-4', 'route', 'get', server_ip], text=True, stderr=subprocess.DEVNULL))
    except subprocess.CalledProcessError:
        chosen = []  # Network may not yet be ready during desktop startup.
    available = {}
    for row in addresses:
        name = row.get('ifname', '')
        root = Path('/sys/class/net') / name
        # Enumerate hardware-backed, UP devices ourselves. VPN policy routes
        # must not make us select a TUN, bridge, veth or plausible NIC name.
        if not name or row.get('operstate') != 'UP' or not (root / 'device').exists() or \
                not root.resolve().as_posix().startswith('/sys/devices/') or \
                root.resolve().as_posix().startswith('/sys/devices/virtual/'):
            continue
        for addr in row.get('addr_info', []):
            if addr.get('family') == 'inet' and addr.get('scope') == 'global':
                host = ipaddress.IPv4Address(addr['local'])
                if host.is_loopback or host.is_link_local or host.is_unspecified or host.is_multicast:
                    continue
                available.setdefault(name, []).append({'name': name, 'host': str(host),
                    'prefixlen': addr['prefixlen'], 'simulated': False})
    candidates = []
    for route in routes:
        if route.get('dst') == 'default' and route.get('dev') in available and route.get('type', 'unicast') == 'unicast':
            candidates.append((int(route.get('metric', 0)), route['dev'], route.get('prefsrc')))
    # A direct on-link server route is also valid without a default gateway.
    if chosen and chosen[0].get('dev') in available:
        name, source = chosen[0]['dev'], chosen[0].get('prefsrc')
    elif candidates:
        _metric, name, source = min(candidates)
    else:
        raise OSError(errno.ENETUNREACH, '没有可用的物理网卡直连路径；不会借用 VPN 或修改用户路由')
    return next((item for item in available[name] if item['host'] == source), available[name][0])


def private_json(path, value):
    path = Path(path)
    if path.exists() or path.is_symlink():
        raise ValueError('拒绝覆盖已有测试配置')
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
        json.dump(value, stream)


def client_tls(ca):
    # An explicit trusted CA, hostname checking and no system/VPN interception roots.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca))
    return context
