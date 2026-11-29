"""Signed, renewable P2P grants, independent of ICE/DTLS/TCP lifetimes."""
import re
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from credentials import canonical
from identity import networks, public_key

GRANT_SECONDS = 300
RENEW_BEFORE = 120
DOMAIN = b'Remote-Link/P2P-Authorization/v1\0'
FIELDS = {'version', 'lease', 'mode', 'networks', 'source_id', 'source_key',
          'target_id', 'target_key', 'epoch', 'issued_at', 'expires_at'}
SIGNALLING_VERSION = 2


def offerer_id(claims):
    """Canonical ICE role, independent of who controls the desktop/TCP stream.

    Both IDs are already covered by the server signature. Swapping application
    direction must not also reverse NAT check timing. This is NOT a guarantee
    of traversal for symmetric NAT or a replacement for authenticated ICE.
    """
    return max(claims['source_id'], claims['target_id'])


def issue(identity, lease_id, lease, source, target, wall=time.time):
    stamp = int(wall())
    value = {'version': 1, 'lease': lease_id, 'mode': lease['mode'],
        'networks': lease['networks'], 'source_id': source['id'], 'source_key': source['device_key'],
        'target_id': target['id'], 'target_key': target['device_key'], 'epoch': lease['epoch'],
        'issued_at': stamp, 'expires_at': stamp + GRANT_SECONDS}
    return {'claims': value, 'signature': identity.key.sign(canonical(value, DOMAIN)).hex()}


def verify(ticket, authority, now):
    if not isinstance(ticket, dict) or set(ticket) != {'claims', 'signature'} or not public_key(authority):
        raise ValueError('缺少协调服务器签名授权')
    claims, signature = ticket['claims'], ticket['signature']
    if not isinstance(claims, dict) or set(claims) != FIELDS or type(claims['version']) is not int or claims['version'] != 1 or \
            not isinstance(signature, str) or not re.fullmatch(r'[a-f0-9]{128}', signature):
        raise ValueError('授权格式无效')
    for name in ('source_id', 'target_id'):
        if not isinstance(claims[name], str) or not re.fullmatch(r'[0-9]{9}', claims[name]):
            raise ValueError('授权设备标识无效')
    if not public_key(claims['source_key']) or not public_key(claims['target_key']) or \
            not isinstance(claims['lease'], str) or not re.fullmatch(r'[a-f0-9]{64}', claims['lease']) or \
            claims['mode'] not in ('desktop', 'desktop-view', 'chat', 'ssh', 'web', 'lan') or \
            type(claims['epoch']) is not int or claims['epoch'] < 1 or \
            type(claims['issued_at']) is not int or type(claims['expires_at']) is not int or \
            claims['expires_at'] - claims['issued_at'] != GRANT_SECONDS or \
            claims['issued_at'] > now + 2 or claims['expires_at'] <= now or \
            networks(claims['networks']) != claims['networks']:
        raise ValueError('授权范围或有效期限无效')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(authority)).verify(bytes.fromhex(signature),
                                                                         canonical(claims, DOMAIN))
    except InvalidSignature:
        raise ValueError('授权签名校验失败') from None
    return claims


class GrantWindow:
    def __init__(self, authority, identity, local_id, info, now):
        self.authority, self.identity, self.local_id = authority, identity, local_id
        self.claims = None
        self.install(info, now)

    def install(self, info, now):
        claims = verify(info.get('authorization'), self.authority, now)
        local, peer = ('target', 'source') if info['incoming'] else ('source', 'target')
        if claims['lease'] != info['lease'] or claims['mode'] != info['mode'] or \
                claims['networks'] != info['networks'] or claims[local + '_id'] != self.local_id or \
                claims[local + '_key'] != self.identity or claims[peer + '_id'] != info['device_id'] or \
                claims[peer + '_key'] != info['device_key']:
            raise ValueError('授权不属于当前连接／设备／网段')
        if self.claims is not None:
            previous = self.claims
            immutable = FIELDS - {'epoch', 'issued_at', 'expires_at'}
            if any(claims[name] != previous[name] for name in immutable):
                raise ValueError('续期不能改变连接身份或扩大权限')
            if claims['epoch'] < previous['epoch'] or claims['issued_at'] < previous['issued_at']:
                raise ValueError('拒绝回退到旧授权')
            if claims['epoch'] == previous['epoch'] and claims != previous:
                raise ValueError('同一代授权被篡改')
        # Atomic reference replacement only. Existing PC, SCTP, streams and
        # network-helper rules are NOT recreated for a credential update.
        self.claims = claims

    def expired(self, now):
        return self.claims['expires_at'] <= now

    def needs_renewal(self, now):
        return self.claims['expires_at'] - now <= RENEW_BEFORE
