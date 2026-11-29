"""Bounded, signed device enrollment. Metadata is reported, not attestation."""
import ipaddress
import json
import platform
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def metadata(interface):
    return validate_metadata({'os': platform.system(), 'release': platform.release(),
        'arch': platform.machine(), 'nic': {'name': interface['name'],
        'address': interface['host'], 'simulated': interface['simulated']}})


def validate_metadata(value):
    if not isinstance(value, dict) or set(value) != {'os', 'release', 'arch', 'nic'}:
        raise ValueError('缺少设备系统和网卡信息')
    if value['os'] not in ('Linux', 'Windows', 'Darwin'):
        raise ValueError('系统类型无效')
    for name, limit in (('release', 128), ('arch', 32)):
        if not isinstance(value[name], str) or not 1 <= len(value[name]) <= limit or \
                not value[name].isprintable():
            raise ValueError('系统信息无效')
    nic = value['nic']
    if not isinstance(nic, dict) or set(nic) != {'name', 'address', 'simulated'} or \
            not isinstance(nic['name'], str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', nic['name']) or \
            type(nic['simulated']) is not bool or not isinstance(nic['address'], str):
        raise ValueError('网卡信息无效')
    address = ipaddress.IPv4Address(nic['address'])
    if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local:
        raise ValueError('设备地址无效')
    return value


def payload(node, nonce, values):
    if not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{64}', nonce):
        raise ValueError('设备注册挑战无效')
    validate_metadata(values.get('metadata'))
    selected = {key: values[key] for key in ('name', 'ssh_key', 'host_key', 'device_key', 'metadata')}
    if 'resume' in values:
        resume = values['resume']
        if not isinstance(resume,dict) or set(resume) != {'token','installation_id'} or \
                not isinstance(resume['token'],str) or not re.fullmatch(r'[a-f0-9]{64}',resume['token']) or \
                not isinstance(resume['installation_id'],str) or \
                not re.fullmatch(r'[A-Za-z0-9_-]{1,64}',resume['installation_id']):
            raise ValueError('恢复会话证明无效')
        selected['resume'] = resume
    return b'Remote-Link/Enrollment/v1\0' + json.dumps(
        {'node': node, 'nonce': nonce, **selected}, sort_keys=True, separators=(',', ':')).encode()


def verify(node, nonce, values):
    signature = values.get('proof')
    if not isinstance(signature, str) or not re.fullmatch(r'[a-f0-9]{128}', signature):
        raise ValueError('缺少设备私钥证明')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(values['device_key'])).verify(
            bytes.fromhex(signature), payload(node, nonce, values))
    except (InvalidSignature, KeyError, TypeError):
        raise ValueError('设备私钥证明校验失败') from None
