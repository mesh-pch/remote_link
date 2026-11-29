"""Non-secret, device-local display name. Never changes keys or access policy."""
import json
import os
import stat
from wire import require, private_write


def valid_name(value):
    require(isinstance(value, str) and 1 <= len(value) <= 64 and
            value == value.strip() and value.isprintable(), '设备名称须为 1–64 个可见字符', 400)
    return value


def load_name(path, default):
    if not path.exists() and not path.is_symlink():
        return default
    info = path.lstat()
    require(not path.is_symlink() and stat.S_ISREG(info.st_mode) and
            info.st_uid == os.getuid() and not info.st_mode & 0o077 and info.st_size <= 512,
            '设备名称配置不安全', 500)
    value = json.loads(path.read_text())
    require(isinstance(value, dict) and set(value) == {'name'}, '设备名称配置无效', 500)
    return valid_name(value['name'])


def rename(agent, token, name):
    name = valid_name(name)
    # Same lock order as registration/logout; a late rename cannot publish an
    # old account or race a reconnect. No bind/hello/drop, no session restart.
    with agent.account_lock, agent.session_lock:
        agent.local_account(token)
        path = agent.state / 'device-name.json'
        previous = load_name(path, agent.configuration['name'])
        import secrets
        staging = path.with_name('.device-name-' + secrets.token_hex(12) + '.json')
        try:
            private_write(staging, json.dumps({'name': name}, ensure_ascii=False))
            agent.rpc('device-name', token=token, name=name)
            try:
                require(not path.is_symlink(), '设备名称配置不安全', 500)
                staging.replace(path)
            except Exception:
                # Best effort to keep the advertised value aligned if a disk
                # failure follows the acknowledgement. Never report success.
                try:
                    agent.rpc('device-name', token=token, name=previous)
                except Exception:
                    pass
                raise
            agent.configuration['name'] = name
        finally:
            staging.unlink(missing_ok=True)
    return {'ok': True, 'name': name}
