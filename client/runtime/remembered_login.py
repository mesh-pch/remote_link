"""Restart login using a server grant and the existing enrolled device key.

The local file contains only a non-bearer reference and binding metadata.
Passwords, access tokens and refresh bearers are NEVER persisted. Requests
use PhysicalTransport (pinned CA/hostname, hardware NIC, signed nonce).
"""
import http.client
import json
import os
import re
import secrets
import stat
import time


class RememberedLogin:
    def __init__(self, agent):
        self.agent = agent
        self.path = agent.state / 'remembered-login.json'
        self.record = None
        self.next_attempt = 0.0
        self.failures = 0
        self.state = 'none'
        try:
            self.record = self.load()
            if self.record:
                self.state = 'pending'
        except (OSError, ValueError, TypeError, KeyError):
            self.state = 'invalid_local_record'

    def load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 2048:
                raise ValueError('unsafe remembered login metadata')
            value = json.load(stream)
        fields = {'version', 'reference', 'installation_id', 'device_key', 'server_ip', 'action'}
        if not isinstance(value, dict) or set(value) != fields or type(value['version']) is not int or value['version'] != 1 or \
                value['device_key'] != self.agent.device.public or value['server_ip'] != self.agent.transport.server_ip or \
                value['action'] not in ('resume', 'forget') or \
                not isinstance(value['reference'], str) or not re.fullmatch('[a-f0-9]{64}', value['reference']) or \
                not isinstance(value['installation_id'], str) or not re.fullmatch('desktop-[a-f0-9]{32}', value['installation_id']):
            raise ValueError('remembered login binding mismatch')
        return value

    def save(self, value):
        root = self.path.parent.lstat()
        if not stat.S_ISDIR(root.st_mode) or root.st_uid != os.getuid() or root.st_mode & 0o077 or self.path.is_symlink():
            raise ValueError('unsafe remembered login directory')
        temporary = self.path.with_name(self.path.name + '.' + secrets.token_hex(8))
        try:
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
                json.dump(value, stream, separators=(',', ':'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temporary.unlink(missing_ok=True)
        self.record = value

    def clear(self):
        self.path.unlink(missing_ok=True)
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.record = None

    def prepare(self, installation):
        # A new successful interactive login supersedes this device's old
        # authorization in the server database. Never store its access token.
        if not re.fullmatch('desktop-[a-f0-9]{32}', installation):
            raise ValueError('invalid native installation')
        self.save({'version': 1, 'reference': secrets.token_hex(32), 'installation_id': installation,
                   'device_key': self.agent.device.public, 'server_ip': self.agent.transport.server_ip,
                   'action': 'resume'})
        self.state, self.next_attempt, self.failures = 'pending', 0.0, 0

    def forget(self):
        if self.record is not None:
            # Persist intent BEFORE networking. An offline logout/crash must
            # never be mistaken for permission to auto-login on the next boot.
            try:
                self.save(dict(self.record, action='forget'))
            except (OSError, ValueError):
                # A full disk may prevent an atomic tombstone, while removal
                # still works. Never keep a usable recovery file deliberately.
                self.record = dict(self.record, action='forget')
                self.clear()
        self.state, self.next_attempt = 'signed_out', 0.0

    def schedule_resume(self):
        # The four-hour grant refresh interval belongs to a valid login. Once
        # its access token expires offline, do not carry that delay into login
        # recovery. The server still decides whether the device grant is valid.
        if self.record is not None and self.record['action'] == 'resume':
            self.state, self.next_attempt, self.failures = 'pending', 0.0, 0

    def tick(self):
        if self.record is None or time.monotonic() < self.next_attempt:
            return
        from wire import Denied
        with self.agent.account_lock:
            record = self.record
            if record is None:
                return
            operation = 'forget' if record['action'] == 'forget' else (
                'remember' if self.agent.auto_token is not None else 'resume')
            self.next_attempt = time.monotonic() + 30
            body = {key: record[key] for key in ('reference', 'installation_id')}
            try:
                status, value, _tls = self.agent.transport.request('POST', '/v1/auth/device/' + operation, body)
                if status != 200 or not isinstance(value, dict):
                    raise OSError('restart authorization temporarily unavailable')
                result = value.get('status')
                if result == 'invalid':
                    self.clear()
                    self.state = 'login_required'
                    return
                if operation == 'forget' and result == 'forgotten':
                    self.clear()
                    self.state = 'signed_out'
                    return
                if operation == 'resume':
                    if result == 'device_limit':
                        self.state = 'device_limit'
                        return
                    session = value.get('session')
                    if result != 'resumed' or not isinstance(session, dict) or \
                            not isinstance(session.get('token'), str) or not re.fullmatch('[a-f0-9]{64}', session['token']) or \
                            type(session.get('expires_at')) is not int or session['expires_at'] <= time.time() or \
                            not isinstance(session.get('account'), dict) or session['account'].get('enabled') is not True:
                        raise ValueError('invalid restart authorization response')
                    # bind revalidates the account, installation, entitlement
                    # and device ownership on the coordinator before use.
                    self.agent.bind(session['token'], record['installation_id'], remember=False)
                elif operation != 'remember' or result != 'remembered':
                    raise ValueError('unexpected restart authorization response')
                self.state, self.failures = 'ready', 0
                self.next_attempt = time.monotonic() + 4 * 3600
            except (OSError, ValueError, KeyError, TypeError, Denied, http.client.HTTPException):
                self.failures += 1
                self.state = 'retrying' if record['action'] != 'forget' else 'signed_out'
                self.next_attempt = time.monotonic() + min(300, 30 * 2 ** min(self.failures - 1, 4))
