"""Verify identity statements against the already TLS-pinned authority key.

An ID/signature is public metadata, never a bearer or permission to connect.
"""
import re
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from credentials import canonical
from identity import public_key

DOMAIN = b'Remote-Link/Account-Identity/v1\0'
FIELDS = {'version', 'account_id', 'public_id', 'username', 'issued_at', 'expires_at'}


def verify_response(value, authority, now=None):
    if not isinstance(value, dict):
        return
    if 'username' in value and 'id' in value:
        proof = value.get('identity_proof')
        if not public_key(authority) or not isinstance(proof, dict) or set(proof) != {'claims', 'signature'}:
            raise ValueError('账户缺少服务器身份签名')
        claims, signature = proof['claims'], proof['signature']
        stamp = int(time.time() if now is None else now)
        if not isinstance(claims, dict) or set(claims) != FIELDS or type(claims['version']) is not int or \
                claims['version'] != 1 or type(claims['account_id']) is not int or claims['account_id'] <= 0 or \
                not isinstance(claims['public_id'], str) or not re.fullmatch(r'[89][0-9]{11}', claims['public_id']) or \
                not isinstance(claims['username'], str) or \
                type(claims['issued_at']) is not int or type(claims['expires_at']) is not int or \
                claims['expires_at'] - claims['issued_at'] != 600 or claims['issued_at'] > stamp + 30 or \
                claims['expires_at'] <= stamp or \
                not isinstance(signature, str) or not re.fullmatch(r'[0-9a-f]{128}', signature) or \
                (claims['account_id'], claims['public_id'], claims['username']) != \
                (value['id'], value.get('public_id'), value['username']):
            raise ValueError('账户身份声明不匹配或已过期')
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(authority)).verify(
                bytes.fromhex(signature), canonical(claims, DOMAIN))
        except InvalidSignature:
            raise ValueError('账户服务器签名校验失败') from None
    for key in ('account', 'session'):
        if key in value:
            verify_response(value[key], authority, now)
