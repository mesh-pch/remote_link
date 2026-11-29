"""Account-scoped LAN target selection; no routes, sockets or fallback."""
import ipaddress
import json
import os
import re
from identity import networks


def preference(account_id, device_id, name):
    # This is a non-secret preference, never an account token or device key.
    if type(account_id) is not int or not 0 < account_id < 2**63 or \
            not isinstance(device_id, str) or not re.fullmatch(r'[0-9]{9}', device_id) or \
            not isinstance(name, str) or not 1 <= len(name) <= 64 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError('内网目标配置无效')
    return {'version': 1, 'account_id': account_id, 'device_id': device_id, 'name': name}


def load_preference(path):
    if path.is_symlink():
        raise ValueError('内网目标配置不能是符号链接')
    if not path.exists():
        return None
    meta = path.stat()
    if not path.is_file() or meta.st_uid != os.getuid() or meta.st_mode & 0o077 or meta.st_size > 4096:
        raise ValueError('内网目标配置权限或大小无效')
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or set(value) != {'version', 'account_id', 'device_id', 'name'} or \
            type(value['version']) is not int or value['version'] != 1:
        raise ValueError('内网目标配置格式无效')
    return preference(value['account_id'], value['device_id'], value['name'])


def select_target(peers, requested, excluded, selected=None):
    if selected is not None:
        if not isinstance(selected, str) or not re.fullmatch(r'[0-9]{9}', selected):
            raise ValueError('内网目标设备 ID 无效')
        peers = [peer for peer in peers if peer.get('device_id') == selected]
        if not peers:
            return None, 'target_offline'
        if not peers[0].get('services') or not peers[0].get('exported_networks'):
            return None, 'sharing_disabled'
    wanted = [ipaddress.ip_network(item) for item in networks(requested)]
    candidates = []
    for peer in peers:
        # Desktop/chat unattended consent is separate. Same-account LAN
        # requires its own service permission, not the desktop toggle.
        if not peer.get("services"):
            continue
        exported = [ipaddress.ip_network(item) for item in networks(peer.get("exported_networks", []))]
        scope = []
        for allowed in exported:
            ranges = [allowed] if not wanted else [n if n.subnet_of(allowed) else allowed
                for n in wanted if n.overlaps(allowed)]
            for net in ranges:
                if not any(net.overlaps(blocked) for blocked in excluded) and str(net) not in scope:
                    scope.append(str(net))
        if scope:
            candidates.append((peer["device_id"], networks(scope)))
    # One transparent LAN gateway in this prototype. Never silently choose a
    # different computer for an identical private IP or merge unrelated LANs.
    if len(candidates) > 1:
        return None, "ambiguous"
    return (candidates[0], "connecting") if candidates else \
        (None, 'scope_unavailable' if selected is not None else 'waiting')
