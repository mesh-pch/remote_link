"""Short-lived, device-key-bound RPC credentials. No network or disk I/O.

This is a private protocol, not an implementation of OAuth DPoP. TLS is still
required. A bearer credential alone cannot authorize a request: its complete
contents must also be signed by the enrolled device, with a one-use nonce.
"""
import collections
import hashlib
import hmac
import json
import re
import secrets
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TTL = 600
REFRESH_AFTER = 300
OVERLAP = 30
PROOF_AGE = 60


def canonical(value, domain):
    return domain + json.dumps(value, sort_keys=True, separators=(',', ':'),
                               ensure_ascii=True, allow_nan=False).encode('ascii')


def payload(request):
    return canonical({k: v for k, v in request.items() if k != 'device_proof'},
                     b'Remote-Link/Device-RPC/v1\0')


def signed(device, request, now=None):
    request = dict(request, proof_time=int(time.time() if now is None else now),
                   proof_nonce=secrets.token_hex(16))
    request['device_proof'] = device.key.sign(payload(request)).hex()
    return request


class DeviceCredentials:
    """Coordinator memory only; bounded by the enrolled-device limit."""
    def __init__(self, clock=time.monotonic, wall=time.time):
        self.clock, self.wall = clock, wall
        self.devices = {}

    def issue(self, node):
        self.devices[node] = {'token': secrets.token_hex(32), 'epoch': 1,
            'issued': self.clock(), 'expires': self.clock() + TTL,
            'previous': None, 'nonces': collections.OrderedDict()}
        return self.response(node)

    def response(self, node):
        record = self.devices[node]
        return {'credential': record['token'], 'epoch': record['epoch'],
                'valid_for': max(0, int(record['expires'] - self.clock())),
                'refresh_in': max(0, int(record['issued'] + REFRESH_AFTER - self.clock())),
                'server_time': int(self.wall())}

    def verify(self, node, key, request):
        record = self.devices.get(node)
        token, epoch = request.get('credential'), request.get('credential_epoch')
        if not record or not isinstance(token, str) or not re.fullmatch(r'[a-f0-9]{64}', token) or type(epoch) is not int:
            raise ValueError('缺少设备短期凭据')
        valid = (epoch == record['epoch'] and self.clock() < record['expires'] and
                 hmac.compare_digest(token, record['token']))
        previous = record['previous']
        valid = valid or bool(previous and epoch == previous['epoch'] and
            self.clock() < (previous['renew_until'] if request.get('op') == 'credential-renew' else previous['until']) and
            hmac.compare_digest(token, previous['token']))
        stamp, nonce, proof = request.get('proof_time'), request.get('proof_nonce'), request.get('device_proof')
        if not valid or type(stamp) is not int or abs(self.wall() - stamp) > PROOF_AGE or \
                not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{32}', nonce) or \
                not isinstance(proof, str) or not re.fullmatch(r'[a-f0-9]{128}', proof):
            raise ValueError('设备凭据或请求证明已过期／无效')
        nonces = record['nonces']
        while nonces and next(iter(nonces.values())) <= self.clock():
            nonces.popitem(last=False)
        if nonce in nonces or len(nonces) >= 1024:
            raise ValueError('重复请求或设备请求过多')
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(proof), payload(request))
        except (InvalidSignature, ValueError, TypeError):
            raise ValueError('设备私钥证明校验失败') from None
        # Keep the nonce longer than either boundary of the accepted wall-clock
        # window, including after rotation. Never accept a captured proof twice.
        nonces[nonce] = self.clock() + 2 * PROOF_AGE + 1

    def renew(self, node, epoch):
        record = self.devices[node]
        # A lost response is safe: the old generation may fetch the SAME new
        # credential during the overlap, rather than rotating it again.
        if epoch == record['epoch'] and self.clock() >= record['issued'] + REFRESH_AFTER:
            record['previous'] = {'token': record['token'], 'epoch': record['epoch'],
                                 'until': min(record['expires'], self.clock() + OVERLAP),
                                 'renew_until': record['expires']}
            record.update(token=secrets.token_hex(32), epoch=record['epoch'] + 1,
                          issued=self.clock(), expires=self.clock() + TTL)
        return self.response(node)


def monotonic_clock():
    """Suspend-aware monotonic clock (CLOCK_BOOTTIME on Linux) so sleep never freezes expiry."""
    if hasattr(time, 'CLOCK_BOOTTIME'):
        try:
            return time.clock_gettime(time.CLOCK_BOOTTIME)
        except OSError:
            pass
    return time.monotonic()


class ClientCredentials:
    """Atomic token handover, separate from account binding and the ICE link."""
    def __init__(self, device, clock=monotonic_clock):
        self.device, self.clock = device, clock
        self.lock = threading.RLock()
        self.token, self.epoch = None, 0
        self.expires, self.refresh_at = 0, 0
        self.wall_base, self.mono_base = 0, 0
        self.retry_at = 0

    def install(self, value, started=None, bootstrap=False):
        token, epoch = value.get('credential'), value.get('epoch')
        ttl, refresh, wall = value.get('valid_for'), value.get('refresh_in'), value.get('server_time')
        if not isinstance(token, str) or not re.fullmatch(r'[a-f0-9]{64}', token) or \
                type(epoch) is not int or epoch < 1 or (not bootstrap and epoch < self.epoch) or \
                type(ttl) is not int or not 0 < ttl <= TTL or \
                type(refresh) is not int or not 0 <= refresh <= REFRESH_AFTER or type(wall) is not int:
            raise ValueError('协调服务器的设备凭据无效')
        now = self.clock()
        started = now if started is None else started
        if started + ttl <= now:
            raise ValueError('设备凭据在交接前已过期')
        with self.lock:
            if not bootstrap and epoch == self.epoch and self.token is not None and token != self.token:
                raise ValueError('相同凭据代次不能替换密钥')
            self.token, self.epoch = token, epoch
            # Count round-trip time against, never in addition to, validity.
            self.expires, self.refresh_at = started + ttl, started + refresh
            self.wall_base, self.mono_base = wall, started
            self.retry_at = 0

    def server_now(self):
        return self.wall_base + self.clock() - self.mono_base

    def envelope(self, node, op, values):
        with self.lock:
            if self.token is None or self.clock() >= self.expires:
                raise ValueError('设备短期凭据已过期，需要重新认证')
            return signed(self.device, {'op': op, 'node': node, 'credential': self.token,
                'credential_epoch': self.epoch, **values}, self.server_now())

    def request(self, node, op, values, exchange):
        # One renewing worker at a time; no logout/bind, DTLS/ICE rebuild or
        # stream closure here. Renew well before expiration, not at its edge.
        with self.lock:
            now = self.clock()
            if self.token and now >= max(self.refresh_at, self.retry_at):
                started = now
                try:
                    response = exchange(self.envelope(node, 'credential-renew', {}))
                    if response.get('ok'):
                        self.install(response['device_credential'], started)
                    elif response.get('status', 502) < 500:
                        return response  # revocation/denial is not a transient failure
                    else:
                        self.retry_at = now + 2
                except OSError:
                    # Still-valid old credentials can serve the existing link.
                    # No extension past expiry and no unauthenticated fallback.
                    self.retry_at = now + 2
            envelope = self.envelope(node, op, values)
        return exchange(envelope)


def http_values(method, path, body, token):
    return {'method': method, 'path': path, 'body_sha256': hashlib.sha256(body).hexdigest(),
            'token': token}
