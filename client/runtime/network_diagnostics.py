"""Bounded, on-demand UDP mapping observations over the physical interface.

One STUN binding cannot identify NAT type. Compare A/B/A on ONE socket and
require stable A before reporting destination-independent/dependent mapping.
This is not RFC 5780 filtering discovery: never invent cone/filtering types,
and never use these observations as authorization or ICE reachability proof.
Public STUN carries no account data, keys, device IDs or application traffic.
"""
import copy
import ipaddress
import threading
import time

from aioice import stun

# Cloudflare's documented public STUN address, not a TURN/relay allocation.
# https://turn.cloudflare.com/ ; no system DNS or proxy path is used.
PUBLIC_STUN = ('162.159.207.1', 3478)
COOLDOWN = 30
ATTEMPTS = (1.0, 2.0)


def address(value):
    if not isinstance(value, (list, tuple)) or len(value) != 2 or \
            not isinstance(value[0], str) or type(value[1]) is not int or not 0 < value[1] <= 65535:
        raise ValueError('invalid mapped endpoint')
    ip = ipaddress.IPv4Address(value[0])
    if ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        raise ValueError('invalid mapped address')
    return str(ip), value[1]


def binding(stream, endpoint, clock=time.monotonic):
    """Ignore unrelated/malformed datagrams, with bounded time and packet count."""
    for timeout in ATTEMPTS:
        packet = stun.Message(stun.Method.BINDING, stun.Class.REQUEST)
        started = clock()
        try:
            stream.sendto(bytes(packet), endpoint)
            for _ in range(32):
                remaining = started + timeout - clock()
                if remaining <= 0:
                    break
                stream.settimeout(remaining)
                data, source = stream.recvfrom(1025)
                if source != endpoint or len(data) > 1024:
                    continue
                try:
                    reply = stun.parse_message(data)
                    if reply.transaction_id != packet.transaction_id or \
                            reply.message_method != stun.Method.BINDING or \
                            reply.message_class != stun.Class.RESPONSE:
                        continue
                    mapped = address(reply.attributes.get('XOR-MAPPED-ADDRESS'))
                except (ValueError, KeyError, TypeError, IndexError):
                    continue
                return {'address': list(mapped), 'rtt_ms': max(0, round((clock() - started) * 1000))}
        except (OSError, TimeoutError):
            pass
    return None


def observe(socket_factory, interface, server_ip, query=binding):
    # Trusted installation configuration only, never an arbitrary UI destination.
    primary = address((server_ip, 34780))
    if primary[0] == PUBLIC_STUN[0]:
        raise ValueError('independent STUN addresses required')
    samples = []
    with socket_factory('udp') as stream:
        local = address(stream.getsockname())
        if local[0] != interface['host'] or interface.get('simulated') is not False:
            raise ValueError('physical source mismatch')
        for endpoint in (primary, PUBLIC_STUN, primary):
            sample = query(stream, endpoint)
            samples.append(sample)
    a, b, again = samples
    mapping, reason = 'unknown', 'incomplete'
    if a and b and again:
        if a['address'] != again['address']:
            reason = 'mapping_changed'
        else:
            reason = 'observed'
            if a['address'] == b['address'] == list(local):
                mapping = 'no_translation'
            elif a['address'] == b['address']:
                mapping = 'endpoint_independent'
            else:
                mapping = 'endpoint_dependent'
    first = a or again
    return {'ok': True, 'version': 1, 'nic': interface['name'], 'source_address': list(local),
            'public_address': first['address'] if first else None,
            'mapping': mapping, 'reason': reason, 'filtering': 'not_measured',
            'rtt_ms': first['rtt_ms'] if first else None,
            'samples': samples, 'measured_at': int(time.time())}


class Diagnostics:
    """Keep click-spam bounded; no timers, file persistence or session changes."""
    def __init__(self, transport):
        self.transport = transport
        self.lock = threading.Lock()
        self.cached = None
        self.next_probe = 0.0

    def run(self):
        if not self.lock.acquire(blocking=False):
            raise ValueError('网络诊断正在进行，请稍候')
        try:
            if self.cached is not None and time.monotonic() < self.next_probe:
                return copy.deepcopy(self.cached)
            self.cached = observe(self.transport.socket, self.transport.interface, self.transport.server_ip)
            self.next_probe = time.monotonic() + COOLDOWN
            return copy.deepcopy(self.cached)
        finally:
            self.lock.release()
