"""First-install device proof over the existing physically-bound TLS channel.

No publisher/device private key or shared enrollment password is distributed.
Proof of work is only an abuse layer; it does not log in an account.
"""
import hashlib
import json
import re
import secrets
import time

from wire import Denied

DOMAIN = b'Remote-Link/First-Device/v1\0'
POW_DOMAIN = b'Remote-Link/First-Device-Work/v1\0'


def node_name(public_key):
    if not isinstance(public_key, str) or not re.fullmatch(r'[a-f0-9]{64}', public_key):
        raise ValueError('设备公钥格式无效')
    return 'dev_' + hashlib.sha256(bytes.fromhex(public_key)).hexdigest()[:28]


def canonical(request):
    return DOMAIN + json.dumps({k: v for k, v in request.items() if k != 'proof'},
                               sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                               allow_nan=False).encode('ascii')


def solve(nonce, public, installation, bits, stopped, clock=time.monotonic):
    if not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{64}', nonce) or \
            type(bits) is not int or not 16 <= bits <= 20:
        raise ValueError('设备登记工作量要求无效')
    prefix = POW_DOMAIN + ':'.join((nonce, public, installation)).encode('ascii') + b':'
    deadline = clock() + 30
    for counter in range(1 << 26):
        if counter % 4096 == 0 and (stopped.is_set() or clock() >= deadline):
            raise TimeoutError('设备登记工作证明已停止或超时')
        value = format(counter, 'x')
        if int.from_bytes(hashlib.sha256(prefix + value.encode('ascii')).digest(), 'big') >> (256 - bits) == 0:
            return value
    raise TimeoutError('设备登记工作证明超出限额')


def ensure(agent):
    installation = agent.configuration.get('first_installation_id')
    if not isinstance(installation, str) or not re.fullmatch(r'[a-f0-9]{32}', installation):
        raise ValueError('新安装标识无效')
    from enrollment import metadata
    base = {'device_key': agent.device.public, 'installation_id': installation,
            'metadata': metadata(agent.interface)}

    def request(op, **extra):
        value = dict(base, op=op, proof_time=int(time.time()), proof_nonce=secrets.token_hex(16), **extra)
        value['proof'] = agent.device.key.sign(canonical(value)).hex()
        result = agent.exchange(value)
        if result.get('ok') is not True:
            raise Denied(result.get('status', 502), result.get('error', '新设备登记失败'))
        return result

    value = request('device-enroll-challenge')
    if value.get('registered') is False:
        solution = solve(value.get('challenge'), agent.device.public, installation,
                         value.get('work_bits'), agent.stop_requested)
        value = request('device-enroll-finish', challenge=value['challenge'], solution=solution)
    if value.get('registered') is not True or value.get('node') != agent.node or \
            not isinstance(value.get('device_id'), str) or not re.fullmatch(r'[0-9]{9}', value['device_id']):
        raise ValueError('新设备登记响应身份不符')
