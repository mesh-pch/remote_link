"""Read-only recognition of supported transparent-proxy socket exclusions.

Never edits nftables, a VPN, routing tables, sysctls, or another process. The
current adapter recognizes Mihomo's own early socket-mark return in BOTH
output hooks. Marks, ports, NIC names and addresses are not hardcoded. An
ambiguous/changed policy is an error, not permission to guess an exclusion.
"""
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path


def uint_mark(value):
    return type(value) is int and 0 < value <= 0xffffffff


def exclusion_mark(document):
    rows = document.get('nftables') if isinstance(document, dict) else None
    if not isinstance(rows, list) or len(rows) > 16384:
        raise ValueError('无法验证透明代理规则')
    tables = [row['table'] for row in rows if isinstance(row, dict) and 'table' in row]
    if not any(row.get('family') == 'inet' and row.get('name') == 'mihomo' for row in tables):
        # No recognized adapter. Do not invent a mark for other firewalls.
        return 0
    chains = [row['chain'] for row in rows if isinstance(row, dict) and 'chain' in row and
              row['chain'].get('family') == 'inet' and row['chain'].get('table') == 'mihomo' and
              row['chain'].get('hook') == 'output']
    candidates = []
    for kind in ('nat', 'route'):
        selected = [row for row in chains if row.get('type') == kind and row.get('policy') == 'accept']
        if len(selected) != 1:
            raise ValueError('透明代理出站策略不受支持')
        rules = [row['rule'] for row in rows if isinstance(row, dict) and 'rule' in row and
                 row['rule'].get('family') == 'inet' and row['rule'].get('table') == 'mihomo' and
                 row['rule'].get('chain') == selected[0]['name']]
        mark = None
        for rule in rules:
            expressions = rule.get('expr')
            if not isinstance(expressions, list) or any(not isinstance(e, dict) or len(e) != 1 for e in expressions):
                raise ValueError('透明代理规则格式不受支持')
            expressions = [e for e in expressions if 'counter' not in e]
            if len(expressions) == 2 and expressions[-1] == {'return': None}:
                match = expressions[0].get('match', {})
                if match.get('op') == '==' and match.get('left') == {'meta': {'key': 'mark'}} and \
                        uint_mark(match.get('right')):
                    mark = match['right']
                    break
            # Only conditional no-op returns may precede the exclusion.
            # Never bypass a drop, jump, redirect or mangle earlier in a chain.
            if not expressions or expressions[-1] != {'return': None} or \
                    any(set(e) != {'match'} for e in expressions[:-1]):
                raise ValueError('透明代理排除规则不在安全位置')
        if mark is None:
            raise ValueError('透明代理没有可验证的出站排除标记')
        candidates.append(mark)
    if candidates[0] != candidates[1]:
        raise ValueError('TCP与UDP的物理出站策略不一致')
    return candidates[0]


def physical_address(nic, host, rows, sysroot=Path('/sys/class/net')):
    if not isinstance(nic, str) or not nic or len(nic) > 15 or '/' in nic:
        raise ValueError('网卡名称无效')
    address = ipaddress.IPv4Address(host)
    if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast:
        raise ValueError('物理源地址无效')
    root = sysroot / nic
    if not (root / 'device').exists() or '/devices/virtual/' in root.resolve().as_posix():
        raise ValueError('拒绝虚拟网卡')
    if not any(row.get('ifname') == nic and row.get('operstate') == 'UP' and any(
            item.get('family') == 'inet' and item.get('scope') == 'global' and item.get('local') == str(address)
            for item in row.get('addr_info', [])) for row in rows):
        raise ValueError('物理网卡或源地址已变化')


def route_matches(rows, nic, host, destination=None):
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return False
    row = rows[0]
    # An authorized LAN request may address this very computer's physical IP
    # (e.g. its sshd). Linux routes that locally even though SO_BINDTODEVICE
    # remains set. This exception is ONLY the already-verified source IP,
    # never a different destination, loopback address or virtual interface.
    if destination == host and row.get('type') == 'local' and row.get('dev') == 'lo' and \
            row.get('dst') == host and row.get('from', host) == host:
        return True
    return row.get('type', 'unicast') == 'unicast' and row.get('dev') == nic and \
        row.get('prefsrc', row.get('src', host)) == host


def read_json(argv):
    # Fixed argv only, no shell or caller-supplied program/flags.
    try:
        result = subprocess.run(argv, capture_output=True, timeout=3,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    except (OSError, subprocess.SubprocessError):
        raise ValueError('无法只读检查本机出站策略') from None
    if result.returncode or len(result.stdout) > 2 * 1024 * 1024:
        raise ValueError('无法只读检查本机出站策略')
    return json.loads(result.stdout)


class Policy:
    def __init__(self, reader=read_json, clock=time.monotonic, uid=None):
        self.reader, self.clock = reader, clock
        self.uid = os.getuid() if uid is None else uid
        if type(self.uid) is not int or not 0 <= self.uid < 0xffffffff:
            raise ValueError('出站策略用户身份无效')
        self.expires, self.mark, self.addresses = 0, None, None

    def select(self, nic, host, destination):
        destination = str(ipaddress.IPv4Address(destination))
        if self.clock() >= self.expires:
            # Refresh atomically. A failed refresh cannot reuse stale rules.
            mark = exclusion_mark(self.reader(['/usr/sbin/nft', '-j', 'list', 'ruleset']))
            addresses = self.reader(['/usr/sbin/ip', '-j', '-4', 'addr', 'show'])
            self.mark, self.addresses, self.expires = mark, addresses, self.clock() + 2
        physical_address(nic, host, self.addresses)
        rows = self.reader(['/usr/sbin/ip', '-j', '-4', 'route', 'get', destination,
                            'from', host, 'oif', nic, 'mark', str(self.mark), 'uid', str(self.uid)])
        if not route_matches(rows, nic, host, destination):
            raise ValueError('出站路径不是指定物理网卡')
        return self.mark
