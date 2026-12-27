"""Isolated Linux real-host agent, using the actual ICE/DTLS engine.

No global routes, VPN configuration or existing sshd keys
are changed. Control is loopback-only; diagnostic IPC is owner-only AF_UNIX.
The private fixture is a test enrollment, not public production enrollment.
"""
import argparse
import asyncio
import contextlib
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import pwd
import re
import secrets
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import tempfile
import time
from pathlib import Path

from config import load
from transport import PhysicalTransport
from remote import Agent, Denied, bridge_tcp, exact, local_handler, private_write, receive, require, send
from identity import destination, networks
from p2p import Engine
import enrollment
from service_watch import CaptureWatch
from close_history import history
from advertising import MediaSlot, ui_descriptor
from desktop_notifications import Notifications

ACCOUNT_RENEW_BEFORE = 3600  # One hour to retry before the eight-hour hard expiry.
ACCOUNT_RETRY_SECONDS = 30

def _local_display_socket(display, allow_root=True):
    if not isinstance(display, str) or not re.fullmatch(r':[0-9]{1,5}(?:\.[0-9]{1,3})?', display):
        return None
    number = display[1:].split('.', 1)[0]
    path = Path('/tmp/.X11-unix') / f'X{number}'
    try:
        info = path.lstat()
        allowed = (0, os.getuid()) if allow_root else (os.getuid(),)
        return path if stat.S_ISSOCK(info.st_mode) and info.st_uid in allowed else None
    except OSError:
        return None


def _safe_xauthority(path_value):
    if not isinstance(path_value, str) or not path_value:
        return None
    candidate = Path(path_value)
    if not candidate.is_absolute():
        return None
    try:
        info = candidate.lstat()
        if stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode) and \
                info.st_uid == os.getuid() and not info.st_mode & 0o022:
            return str(candidate)
    except OSError:
        pass
    return None


def _systemd_user_x11_env():
    try:
        result = subprocess.run(
            ['systemctl', '--user', 'show-environment'],
            capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if result.returncode != 0:
        return {}
    found = {}
    for line in result.stdout.splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            if key in ('DISPLAY', 'XAUTHORITY'):
                found[key] = value
    return found


def _unique_owned_x11_display():
    directory = Path('/tmp/.X11-unix')
    try:
        entries = list(directory.iterdir())
    except OSError:
        return None
    uid = os.getuid()
    owned = []
    for entry in entries:
        if not re.fullmatch(r'X[0-9]{1,5}', entry.name):
            continue
        try:
            info = entry.lstat()
            if stat.S_ISSOCK(info.st_mode) and info.st_uid == uid:
                owned.append(':' + entry.name[1:])
        except OSError:
            continue
    return owned[0] if len(owned) == 1 else None


def resolve_x11_environment(configuration, environment=None):
    """Resolve this user's live local X11 DISPLAY/XAUTHORITY.

    Ubuntu GDM can alternate a user's X11 display between :0 and :1 across
    reboots. If config.json holds a stale display socket, recover cleanly from
    the current session environment or this user's unique owned X11 socket
    without ever crossing into another user's display.
    """
    env = os.environ if environment is None else environment
    configured_display = configuration.get('display', '') if isinstance(configuration, dict) else ''
    configured_auth = configuration.get('xauthority', '') if isinstance(configuration, dict) else ''
    if _local_display_socket(configured_display) is not None:
        auth = _safe_xauthority(configured_auth) or _safe_xauthority(env.get('XAUTHORITY', '')) or configured_auth
        return configured_display, auth
    live_display = env.get('DISPLAY', '')
    live_auth = _safe_xauthority(env.get('XAUTHORITY', ''))
    if _local_display_socket(live_display) is not None:
        return live_display, live_auth or _safe_xauthority(configured_auth) or configured_auth
    systemd_env = _systemd_user_x11_env()
    sd_display = systemd_env.get('DISPLAY', '')
    sd_auth = _safe_xauthority(systemd_env.get('XAUTHORITY', ''))
    if _local_display_socket(sd_display) is not None:
        return sd_display, sd_auth or live_auth or _safe_xauthority(configured_auth) or configured_auth
    unique_display = _unique_owned_x11_display()
    if unique_display is not None:
        return unique_display, sd_auth or live_auth or _safe_xauthority(configured_auth) or configured_auth
    return configured_display, configured_auth


def verify_native_peer(binary, peer_pid, peer_uid):
    require(peer_uid == os.getuid() and type(peer_pid) is int and peer_pid > 0,
            '拒绝其他用户的登录恢复', 403)
    native = binary.lstat()
    peer = Path(f'/proc/{peer_pid}')
    executable = peer.joinpath('exe').stat()
    require(stat.S_ISREG(native.st_mode) and native.st_uid == peer_uid and
            not native.st_mode & 0o022 and peer.stat().st_uid == peer_uid and
            (native.st_dev, native.st_ino) == (executable.st_dev, executable.st_ino),
            '只允许本安装包的原生窗口恢复登录', 403)


def native_viewer_command(binary, path, device_id, read_only=False, quality=7):
    require(isinstance(device_id, str) and re.fullmatch(r'[0-9]{9}', device_id),
            '目标设备 ID 无效', 400)
    require(type(read_only) is bool, '会话权限无效', 400)
    require(type(quality) is int and quality in (4, 7, 9), '会话画质无效', 400)
    return [str(binary), '--viewer-socket', str(path), '--peer-id', device_id] + \
        (['--viewer-read-only'] if read_only else []) + \
        (['--viewer-quality', str(quality)] if quality != 7 else [])


class RealAgent(Agent):
    def __init__(self, configuration, transport=None):
        self.configuration = configuration
        self.transport = transport if transport is not None else PhysicalTransport(configuration)
        fixture = Path(configuration['directory'])
        super().__init__(configuration['node'], fixture, fixture / 'state', transport=self.transport)
        from device_name import load_name
        self.configuration['name'] = load_name(self.state / 'device-name.json', configuration['name'])
        self.stun_uri = 'stun:' + configuration['server_ip'] + ':34780'
        self.nat_prediction_window = configuration.get('nat_prediction_window', 8)
        require(type(self.nat_prediction_window) is int and 0 <= self.nat_prediction_window <= 8,
                'NAT 探测窗口超出安全边界', 400)
        self.peer_host_network = ipaddress.ip_network(
            f"{self.interface['host']}/{self.interface['prefixlen']}", strict=False)
        self.auto_excluded = [self.peer_host_network]
        self.helper_grants = None
        self.ice_diagnostics = True
        self.service_ports = {'desktop': 32126, 'desktop-view': 32127, 'ssh': 32125, 'web': 32124}
        self.grants = {}
        self.lease_proxies = {}
        self.lease_apps = {}
        self.proxy_lock = threading.RLock()
        self.log_files = []
        self.capture_children = []
        history(self)  # Before starting GUI reapers or the P2P event-loop thread.
        self.account_lock = threading.RLock()
        self.account_session_expiry = 0
        self.account_renew_next = 0.0
        self.account_renew_count = 0
        self.account_renew_error = None
        self.registration_needed = threading.Event()
        self.registration_next = 0.0
        self.registration_failures = 0
        self.registration_recoveries = 0
        self.registration_stage = 'metadata'
        self.registration_last_error = None
        self.registration_log_next = 0.0
        self.bound_installation_id = None
        self.stop_requested = threading.Event()
        self.notifications = Notifications()
        from network_diagnostics import Diagnostics
        self.network_diagnostics = Diagnostics(self.transport)
        # Local UI capability, NOT an account session or a server credential.
        # Only an owner/executable-verified native IPC peer can obtain it.
        self.guest_token = 'guest-' + secrets.token_hex(32)
        self.transport.authorize = self.authorize_http
        from account_identity import verify_response
        self.transport.verify_account = lambda value: verify_response(value, self.authorization_key)
        self.advertisement = MediaSlot(self)
        from remembered_login import RememberedLogin
        self.recovery = RememberedLogin(self)

    def is_guest(self, token):
        return isinstance(token, str) and hmac.compare_digest(token, self.guest_token)

    def local_account(self, token):
        if self.is_guest(token):
            return
        return super().local_account(token)

    def rpc(self, op, **values):
        if self.is_guest(values.get('token')):
            require(op in ('status', 'prepare'), '此操作需要登录账户', 401)
            values['token'] = None  # Never upload the local UI capability.
        try:
            credentials = getattr(self,'device_credentials',None)
            if op not in ('challenge','hello') and credentials is not None and \
                    credentials.clock() >= credentials.expires:
                self.registration_needed.set()
                raise Denied(503,'设备凭据需持钥重新登记',registration_required=True)
            return super().rpc(op, **values)
        except Denied as error:
            if error.registration_required:
                tag = getattr(error, 'device_credential_tag', None)
                if tag is None:
                    self.registration_needed.set()
                else:
                    with credentials.lock:
                        current = ((credentials.epoch, hashlib.sha256(credentials.token.encode('ascii')).digest())
                                   if credentials.token is not None else None)
                        if current == tag or credentials.clock() >= credentials.expires:
                            self.registration_needed.set()
                        else:
                            # A delayed failure belongs to a credential already
                            # replaced by signed enrollment/renewal. Still deny
                            # this request; do not re-enroll the new generation.
                            error.registration_required = False
            raise
        except ValueError:
            if credentials is not None and credentials.clock() >= credentials.expires:
                self.registration_needed.set()
                raise Denied(503,'设备凭据需持钥重新登记',registration_required=True) from None
            raise

    def register_current_device(self, resume=False):
        # One background owner performs recovery. Hold the same lock order as
        # bind/unbind, so concurrent logout/account switching cannot revive an
        # old bearer. The hello signature covers any resumed account session.
        with self.account_lock, self.session_lock:
            self.registration_stage = 'metadata'
            if getattr(self, 'first_install', False):
                from device_bootstrap import ensure
                ensure(self)
            values = {'name':self.configuration['name'],'ssh_key':self.ssh_key,'host_key':self.host_key,
                'device_key':self.device.public,'metadata':enrollment.metadata(self.interface)}
            token, account_id, installation_id = self.auto_token,self.auto_account_id,self.bound_installation_id
            if resume and token is not None and installation_id is not None:
                values['resume'] = {'token':token,'installation_id':installation_id}
            self.registration_stage = 'challenge'
            nonce = self.rpc('challenge')['nonce']
            values['proof'] = self.device.key.sign(enrollment.payload(self.node,nonce,values)).hex()
            self.registration_stage = 'hello'
            result = self.rpc('hello',nonce=nonce,**values)
            self.registration_stage = 'validate'
            require(self.identity is None or result.get('device_id') == self.identity,
                    '设备登记身份发生变化，拒绝静默替换',409)
            self.identity = result['device_id']
            if 'resume' in values:
                restored = result.get('account_resume')
                require(isinstance(restored,dict),'协调服务不支持安全会话恢复',503)
                if restored.get('status') == 'invalid':
                    self.unbind()  # Real expiry/revocation stays terminal.
                else:
                    require(restored.get('status') == 'resumed' and restored.get('account_id') == account_id and
                        restored.get('installation_id') == installation_id and
                        type(restored.get('expires_at')) is int and restored['expires_at'] > time.time(),
                        '恢复响应身份或期限不匹配',503)
                    self.account_session_expiry = restored['expires_at']
            self.registration_stage = 'ready'
            return result

    def rename_device(self, token, name):
        # Unlike connection initiation, renaming requires this device's
        # currently bound account, not the anonymous UI capability.
        require(not self.is_guest(token), '请先登录账户再修改设备名称', 401)
        from device_name import rename
        return rename(self, token, name)

    def registration_tick(self):
        credentials = self.device_credentials
        if credentials.clock() >= credentials.expires:
            self.registration_needed.set()
        if not self.registration_needed.is_set():
            return True
        if time.monotonic() < self.registration_next:
            return False
        try:
            self.register_current_device(resume=True)
            self.registration_needed.clear()
            self.registration_next = 0.0
            self.registration_failures = 0
            self.registration_recoveries += 1
            return True
        except (OSError,ValueError,KeyError,Denied) as error:
            self.registration_failures += 1
            now = time.monotonic()
            self.registration_next = now + min(30,2**min(self.registration_failures,5))
            from recovery_diagnostics import failure
            self.registration_last_error = failure(error, self.registration_stage, time.time())
            if now >= getattr(self, 'registration_log_next', 0):
                self.registration_log_next = now + 60
                value = self.registration_last_error
                print('[REAL] 设备重新登记未完成：stage={stage} kind={kind} status={status}；'
                      '保留账户，按退避重试'.format(**value), flush=True)
            # Preserve local account/valid P2P streams during an outage. This
            # does not extend a credential/grant or bypass a later revocation.
            return False

    def status(self, token):
        if token is None:
            value = super().status(None)
            value['verification_code'] = None
            return value
        if self.is_guest(token):
            value = super().status(None)
            value['chat'] = self.chat.snapshot()
            return value
        self.local_account(token)
        return super().status(token)

    def authorize_http(self, method, path, body, token):
        from credentials import http_values
        # Refresh the device credential first if necessary. Login is an
        # authenticated device bootstrap, not an anonymous business operation.
        if time.monotonic() >= self.device_credentials.refresh_at:
            self.rpc('heartbeat')
        return self.device_credentials.envelope(self.node, 'account-http',
            http_values(method, path, body, token))

    def exchange(self, request):
        with self.transport.secure(32118) as stream:
            send(stream, request)
            result = receive(stream)
        return result

    def physical_socket(self, kind):
        return self.transport.socket(kind, (self.transport.server_ip, 32118) if kind == 'tcp' else None)

    def service_socket(self, host, port):
        if host == '127.0.0.1':
            require(port in self.service_ports.values(), '拒绝未知本机服务端口')
            if port in (self.service_ports['desktop'], self.service_ports['desktop-view']):
                require(self.desktop_available(), '本机桌面服务正在恢复，请稍后重试', 503)
                stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    stream.settimeout(5)
                    stream.connect(str(self.state / ('view.sock' if port == self.service_ports['desktop-view'] else 'desktop.sock')))
                    return stream
                except BaseException:
                    stream.close()
                    raise
            # Loopback is local IPC, not external traffic through the VPN.
            stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                stream.settimeout(5)
                stream.bind(('127.0.0.1', 0))
                stream.connect((host, port))
                return stream
            except BaseException:
                stream.close()
                raise
        # Bridge already validates the grant CIDRs. Repeat the destination
        # boundary here and bind ALL target-side external TCP to the NIC.
        destination(host, port, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'], self.excluded)
        return self.transport.socket('tcp', (host, port))

    def disconnect_lan(self, release=True):
        if self.lan is None:
            return {'ok': True}
        return super().disconnect_lan(release)

    def _helper_running(self):
        try:
            path = self.helper_path()
            metadata = path.lstat()
            if not (stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.getuid() and
                    not metadata.st_mode & 0o077):
                return False
            self.net_request({'op': 'status'})
            return True
        except (OSError, ValueError, Denied):
            return False

    @staticmethod
    def _helper_install_error(returncode, stderr_text):
        text = stderr_text or ''
        if '已有内网助手属于其他设备或授权服务器，拒绝覆盖身份' in text:
            return (409, '检测到旧安装残留的内网助手，拒绝覆盖身份；请先清理旧助手配置后重试')
        if '同名服务不是当前设备的临时内网助手' in text or '存在同名服务但安装不完整' in text:
            return (409, '检测到异常的同名内网助手服务，请先清理后再重试')
        if '本机设备身份不匹配' in text or '请先启动新版客户端完成 TLS 设备登记' in text:
            return (409, '本机设备身份尚未就绪，请重新登录后再开启内网访问')
        if returncode in (126, 127):
            return (403, '未完成系统密码授权，内网访问未开启')
        return (503, '内网权限助手启动失败，请确认本机图形授权正常后重试')

    def ensure_helper_installed(self):
        if self._helper_running():
            return
        fixture = getattr(self, 'fixture', None)
        cfg = getattr(self, 'configuration', None)
        if not isinstance(fixture, Path) or not isinstance(cfg, dict) or not cfg.get('display'):
            return
        bundle = fixture.parent
        agent_bin = bundle / 'bin/remote-link-agent/remote-link-agent'
        if not Path('/usr/bin/pkexec').is_file() or not agent_bin.is_file():
            return
        env = os.environ.copy()
        display, xauthority = resolve_x11_environment(cfg, env)
        if not display:
            return
        env['DISPLAY'] = display
        if xauthority:
            env['XAUTHORITY'] = xauthority
        try:
            result = subprocess.run(
                ['/usr/bin/pkexec', 'env', f'SUDO_UID={os.getuid()}', str(agent_bin), '--install-net-helper', str(bundle)],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=60, check=False,
            )
        except subprocess.TimeoutExpired:
            raise Denied(504, '系统密码授权超时，请重试') from None
        except OSError:
            raise Denied(503, '无法调用系统授权弹窗，请检查 pkexec 环境') from None
        if result.returncode != 0:
            code, message = self._helper_install_error(result.returncode, result.stderr)
            raise Denied(code, message)
        if not self._helper_running():
            raise Denied(503, '内网权限助手未就绪，请稍后重试')

    def select_lan_target(self, token, device_id):
        result = super().select_lan_target(token, device_id)
        try:
            self.ensure_helper_installed()
        except Denied:
            with self.session_lock:
                self.auto_state = 'helper_required'
            raise
        with self.session_lock:
            self.auto_next = 0
        self.auto_tick()
        return result

    def resume_lan(self):
        result = super().resume_lan()
        try:
            self.ensure_helper_installed()
        except Denied:
            with self.session_lock:
                self.auto_state = 'helper_required'
            raise
        with self.session_lock:
            self.auto_next = 0
        self.auto_tick()
        return result

    def connect_lan(self, grant, auto_session=None):
        require(self.helper_path().is_socket(), '需要一次安装独立的系统内网权限助手', 501)
        # Wait outside session/LAN locks; desktop heartbeats and GUI polling
        # continue. The parent rechecks cancellation/generation after waiting.
        self.helper_grant_window().wait_start(grant['authorization'], self.closed)
        return super().connect_lan(grant, auto_session)

    def helper_grant_window(self):
        from helper_grants import HelperGrants
        if self.helper_grants is None:
            self.helper_grants = HelperGrants(self.authorization_key, self.device_credentials.server_now)
        return self.helper_grants

    @staticmethod
    def helper_path():
        return Path('/run/remote-link-test') / f'net-{os.getuid()}.sock'

    def net_request(self, value):
        from lan_helper import sign
        operation = value.get('op')
        window = None
        if operation in ('start', 'renew'):
            window = self.helper_grant_window()
            value = dict(value, authorization=window.select(operation, value.get('authorization')))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(5)
            stream.connect(str(self.helper_path()))
            _pid, uid, _gid = struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(uid == 0, '独立内网权限助手身份错误', 500)
            send(stream, sign(self.device, value))
            result = receive(stream)
        require(result.get('ok'), result.get('error', '独立内网权限助手不可用'), 409)
        if window is not None:
            window.accepted = value['authorization']
        elif operation == 'stop' and self.helper_grants is not None:
            self.helper_grants.accepted = None
        return result

    def bind(self, token, installation_id, remember=True):
        initial = []
        if self.peer_host_network.prefixlen >= 16:
            try:
                initial = networks([str(self.peer_host_network)])
            except ValueError:
                pass  # Never expose a public, VPN or overbroad default network.
        with self.account_lock:
            previous_token = self.auto_token
            result = super().bind(token, installation_id, default_exported_networks=initial)
            self.bound_installation_id = installation_id
            expiry = result.get('expires_at')
            self.account_session_expiry = expiry if type(expiry) is int else 0
            self.account_renew_error = None
            recovery = getattr(self, 'recovery', None)
            if remember and recovery is not None and (previous_token != token or recovery.record is None):
                try:
                    recovery.prepare(installation_id)
                except (OSError, ValueError):
                    recovery.state = 'storage_unavailable'
            return result

    def unbind(self, forget=True):
        self.advertisement.clear()
        if hasattr(self, 'desktop_flow'):
            self.desktop_flow.reset()
        with self.account_lock:
            recovery = getattr(self, 'recovery', None)
            storage_error = None
            if forget and recovery is not None:
                try:
                    recovery.forget()
                except (OSError, ValueError) as error:
                    storage_error = error
                    recovery.state = 'storage_unavailable'
            elif recovery is not None:
                recovery.schedule_resume()
            self.account_session_expiry = 0
            self.bound_installation_id = None
            self.account_renew_next = 0.0
            self.account_renew_error = None
            result = super().unbind()
            if storage_error is not None:
                raise OSError('本地自动登录授权无法清除，请在账户中撤销此设备') from None
            return result

    def account_heartbeat(self):
        # A heartbeat already in flight can report the OLD login revoked
        # while a normal login/bind has installed a new one. Never let that
        # stale result sign out the new session or revoke its restart grant.
        with self.account_lock, self.session_lock:
            identity = (self.auto_token, self.auto_account_id, self.auto_generation)
        heartbeat = self.rpc('heartbeat', desktop_available=self.desktop_available())
        if heartbeat.get('account_invalid'):
            with self.account_lock:
                with self.session_lock:
                    current = (self.auto_token, self.auto_account_id, self.auto_generation)
                if identity[0] is not None and identity == current:
                    with contextlib.suppress(OSError, Denied):
                        self.unbind()
        return heartbeat

    def account_tick(self, force=False, allow_network=True):
        # The background device process owns renewal even when every GUI is
        # closed, LAN is paused or the optional network helper is not installed.
        # No stored password/refresh secret and no local "extend expiry" shortcut.
        with self.account_lock:
            with self.session_lock:
                token, account_id, generation = self.auto_token, self.auto_account_id, self.auto_generation
                expiry = self.account_session_expiry
            if token is None:
                return {'ok': True, 'logged_in': False, 'renewed': False}
            # A retry/backoff cannot suspend the last verified hard deadline.
            # Run this local boundary even while device registration is offline;
            # an expired account must not be included in a recovery hello.
            if type(expiry) is not int or expiry <= time.time():
                with contextlib.suppress(OSError, Denied):
                    self.unbind(forget=False)
                return {'ok': False, 'logged_in': False, 'renewed': False,
                        'status': 401, 'error': '登录已失效或服务到期，请重新登录'}
            if not allow_network or (not force and (time.monotonic() < self.account_renew_next or
                              expiry > time.time() + ACCOUNT_RENEW_BEFORE)):
                return {'ok': True, 'logged_in': True, 'renewed': False, 'expires_at': expiry}
            try:
                result = self.rpc('account-session-renew')
                session = result.get('session')
                require(isinstance(session, dict) and session.get('token') == token and
                        isinstance(session.get('account'), dict) and
                        session['account'].get('id') == account_id and session['account'].get('enabled') is True and
                        type(session.get('expires_at')) is int and session['expires_at'] > time.time(),
                        '账户续期响应不匹配', 503)
                with self.session_lock:
                    require((token, account_id, generation) ==
                            (self.auto_token, self.auto_account_id, self.auto_generation),
                            '登录在续期期间已发生变化', 409)
                    self.account_session_expiry = session['expires_at']
                    self.account_renew_count += 1
                    self.account_renew_error = None
                    self.account_renew_next = time.monotonic() + ACCOUNT_RETRY_SECONDS
                return {'ok': True, 'logged_in': True, 'renewed': True,
                        'expires_at': session['expires_at']}
            except (OSError, ValueError, KeyError, Denied) as error:
                self.account_renew_next = time.monotonic() + ACCOUNT_RETRY_SECONDS
                invalid = (isinstance(error, Denied) and error.status in (401, 402, 403)) or \
                    expiry <= time.time()
                self.account_renew_error = 'login_required' if invalid else 'retrying'
                if invalid:
                    # Actual revocation/expiry is not a temporary network error.
                    # Clearing local access must also work if the server is down.
                    with contextlib.suppress(OSError, Denied):
                        # An elapsed short-lived token is not a revoked
                        # device grant. The server still checks the grant and
                        # account afresh; never extend the old access token.
                        self.unbind(forget=isinstance(error, Denied) and error.status in (401, 402, 403))
                return {'ok': False, 'logged_in': not invalid, 'renewed': False,
                        'status': 401 if invalid else error.status if isinstance(error, Denied) else 503,
                        'error': '登录已失效或服务到期，请重新登录' if invalid else '账户续期暂不可用，将自动重试'}

    def shutdown_native(self, values, peer_pid, peer_uid):
        # Owner-checked native IPC only, never an account/public/diagnostic API.
        require(isinstance(values, dict) and set(values) == {'op', 'installation_id'} and
                values['op'] == 'shutdown-native', '停止请求格式无效', 400)
        verify_native_peer(self.fixture.parent / 'bin/remote-link-desktop', peer_pid, peer_uid)
        preferences = self.fixture / 'desktop/desktop.json'
        metadata = preferences.lstat()
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == peer_uid and
                not metadata.st_mode & 0o077 and metadata.st_size <= 8192,
                '客户端安装身份文件不安全', 403)
        installation = json.loads(preferences.read_text()).get('installation_id')
        require(isinstance(installation, str) and re.fullmatch(r'desktop-[a-fA-F0-9]{32}', installation) and
                values['installation_id'] == installation, '停止请求的安装身份不匹配', 403)
        require(not self.desktop_clients.available(), '其他窗口仍在使用设备服务，请先关闭其他窗口', 409)
        timer = threading.Timer(.15, self.stop_requested.set)
        timer.daemon = True
        timer.start()  # Allow this request's ACK before closing local sockets.
        return {'ok': True, 'stopping': True}

    def resume_session(self, values, peer_pid, peer_uid):
        # Not a diagnostic operation: only the native executable in this exact
        # installation may receive the credential, directly over private IPC.
        binary = self.fixture.parent / 'bin/remote-link-desktop'
        verify_native_peer(binary, peer_pid, peer_uid)
        preferences = self.fixture / 'desktop/desktop.json'
        metadata = preferences.lstat()
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == peer_uid and
                not metadata.st_mode & 0o077 and metadata.st_size <= 8192,
                '客户端安装身份文件不安全', 403)
        installation_id = json.loads(preferences.read_text()).get('installation_id')
        require(isinstance(installation_id, str) and
                re.fullmatch(r'desktop-[a-fA-F0-9]{32}', installation_id) and
                values.get('installation_id') == installation_id,
                '恢复登录的安装身份不匹配', 403)
        with self.session_lock:
            token, account_id, generation = self.auto_token, self.auto_account_id, self.auto_generation
        if token is None:
            return {'ok': True, 'session': None, 'guest_token': self.guest_token}
        # Revalidate on the real TLS account service, with NIC binding and a
        # device-key proof. Never manufacture a login from agent health alone.
        status, account, _tls = self.transport.request('GET', '/v1/me', token=token)
        if status == 401:
            return {'ok': True, 'session': None, 'guest_token': self.guest_token}
        require(status == 200 and isinstance(account, dict) and account.get('id') == account_id and
                account.get('enabled') is True, '登录检查暂不可用', 503)
        status, devices, _tls = self.transport.request('GET', '/v1/devices', token=token)
        if status == 401:
            return {'ok': True, 'session': None, 'guest_token': self.guest_token}
        require(status == 200 and isinstance(devices, list), '设备登录检查暂不可用', 503)
        matches = [item for item in devices if isinstance(item, dict) and item.get('device_id') == installation_id]
        if len(matches) != 1 or type(matches[0].get('expires_at')) is not int or matches[0]['expires_at'] <= time.time():
            return {'ok': True, 'session': None, 'guest_token': self.guest_token}
        with self.session_lock:
            require((token, account_id, generation) ==
                    (self.auto_token, self.auto_account_id, self.auto_generation),
                    '登录已发生变化，请重新打开窗口', 409)
            return {'ok': True, 'guest_token': self.guest_token, 'session': {
                'token': token, 'account': account, 'expires_at': matches[0]['expires_at']}}

    def auto_tick(self):
        with self.session_lock:
            if not self.auto_token or self.auto_paused or self.auto_busy or self.lan or \
                    time.monotonic() < self.auto_next:
                return
            generation = self.auto_generation
        try:
            path = self.helper_path()
            metadata = path.lstat()
            require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.getuid() and
                    not metadata.st_mode & 0o077, '内网权限助手接口不安全', 503)
            # A leftover socket is not a running privileged helper. Check its
            # root peer and signed, bounded local protocol BEFORE allocating
            # any remote authorization / ICE transport / NAT mapping.
            self.net_request({'op': 'status'})
        except (OSError, ValueError, Denied):
            with self.session_lock:
                if generation == self.auto_generation:
                    self.auto_state = 'helper_required'
                    self.auto_next = time.monotonic() + 3
            return
        return super().auto_tick()

    def authorization_renewed(self, info):
        with self.lan_lock:
            if self.lan is not None and self.lan[0] == info['lease']:
                self.net_request({'op': 'renew', 'port': self.lan[1].server_address[1],
                                  'authorization': info['authorization']})

    def start_services(self):
        user = pwd.getpwuid(os.getuid()).pw_name
        configuration = self.state / 'sshd_config'
        private_write(configuration, f'''Port 32125
ListenAddress 127.0.0.1
HostKey {self.state / 'host'}
PidFile {self.state / 'sshd.pid'}
AuthorizedKeysFile {self.state / 'authorized_keys'}
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
UsePAM no
AllowUsers {user}
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PermitUserRC no
MaxAuthTries 3
StrictModes yes
''')
        tools = self.fixture / self.configuration['tools']
        sshd = tools / 'usr/sbin/sshd'
        sshd_env = os.environ.copy()
        if not sshd.is_file():
            sshd = Path('/usr/sbin/sshd')  # source-only development mode
        else:
            sshd_env['LD_LIBRARY_PATH'] = str(tools / 'usr/lib/x86_64-linux-gnu')
        subprocess.run([str(sshd), '-t', '-f', str(configuration)], env=sshd_env, check=True)
        self.start_child([str(sshd), '-D', '-e', '-f', str(configuration)], 'sshd.log', sshd_env)
        agent = self
        class Site(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({'node': agent.node, 'device_id': agent.identity,
                    'user': user, 'message': '真实电脑上的独立测试网站；数据仅经加密 P2P'}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Content-Security-Policy', "default-src 'none'")
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass
        self.site = http.server.ThreadingHTTPServer(('127.0.0.1', 32124), Site)
        self.site.daemon_threads = True
        self.site_started = False
        threading.Thread(target=self.site.serve_forever, daemon=True).start()
        self.site_started = True
        # Owner-only Unix socket: do not expose passwordless RFB on TCP,
        # including to other local users. The real logged-in X11 desktop is
        # captured; only explicitly authorized P2P desktop grants reach it.
        self.capture = CaptureWatch(self.start_capture, self.capture_socket_ready, self.capture_failed)
        self.capture.tick()

    def start_capture(self):
        desktop = self.state / 'desktop.sock'
        # Keep every capture address no longer than the already-required
        # control.sock IPC path. Linux sun_path has 107 pathname bytes plus
        # NUL; desktop-view.sock could overflow on otherwise valid installs.
        view = self.state / 'view.sock'
        for path in (desktop, view):
            if not path.exists() and not path.is_symlink():
                continue
            require(not path.is_symlink() and path.is_socket() and path.stat().st_uid == os.getuid(),
                    '桌面 socket 状态异常', 500)
            path.unlink()
        tools = self.fixture / self.configuration['tools']
        environment = os.environ.copy()
        display, xauthority = resolve_x11_environment(self.configuration, environment)
        environment['DISPLAY'] = display
        environment['XAUTHORITY'] = xauthority
        environment['LD_LIBRARY_PATH'] = str(tools / 'usr/lib/x86_64-linux-gnu')
        capture = self.fixture.parent / 'bin/remote-link-capture'
        require(capture.is_file() and not capture.is_symlink() and os.access(capture, os.X_OK),
                '安装包缺少原生桌面组件；不会下载依赖或回退旧采集后端', 503)
        return self.start_child([str(capture), str(desktop), str(view)], 'desktop.log', environment,
                                critical=False, capture=True)

    def capture_socket_ready(self):
        try:
            for desktop in (self.state / 'desktop.sock', self.state / 'view.sock'):
                if desktop.is_symlink() or not desktop.is_socket() or desktop.stat().st_uid != os.getuid():
                    return False
                os.chmod(desktop, 0o600)
            return True
        except OSError:
            return False

    def desktop_available(self):
        return self.capture.available()

    def capture_failed(self, process, code):
        print(f'[REAL] 桌面采集进程退出 ({code})，仅恢复桌面服务；保留登录、SSH 和内网通道', flush=True)
        if self.p2p is not None:
            with contextlib.suppress(Exception):
                self.p2p.run(self.p2p.end_desktops('incoming'), 7)
        if process is not None:
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()  # only this owned, already-terminated child
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=1)
            if process.poll() is not None and process in self.capture_children:
                self.capture_children.remove(process)

    def start_child(self, argv, log_name, environment=None, critical=True, capture=False):
        with open(self.state / log_name, 'ab', buffering=0) as log:
            os.chmod(self.state / log_name, 0o600)
            process = subprocess.Popen(argv, stdout=log, stderr=log, env=environment)
        (self.capture_children if capture else self.children if critical else self.apps).append(process)
        return process

    def login_test(self):
        # Test credentials are read only from the owner-only prepared fixture.
        # Session tokens stay in memory, just as in the native UI worker.
        with self.account_lock:
            account_path = self.fixture / 'test-account.json'
            require(account_path.is_file() and not account_path.is_symlink() and
                    account_path.stat().st_mode & 0o077 == 0, '测试账户文件权限不安全', 500)
            account = json.loads(account_path.read_text())
            preferences = json.loads((self.fixture / 'desktop' / 'desktop.json').read_text())
            body = dict(account, device_id=preferences['installation_id'])
            status, value, _tls = self.transport.request('POST', '/v1/login', body)
            require(status == 200, '测试账户登录失败', status)
            self.bind(value['token'], preferences['installation_id'])
            return {'ok': True, 'account': value['account']['username'], 'device_id': self.identity}

    def prefs_test(self, values):
        require(self.auto_token is not None, '请先登录', 401)
        return self.rpc('preferences', token=self.auto_token,
            code_enabled=values.get('code_enabled', True), passwordless=values.get('passwordless', True),
            services=values.get('services', True), exported_networks=networks(values.get('exported_networks', [])))

    def establish(self, token, device_id, code, mode, wanted=None, phase_callback=None,
                  lease_callback=None, cancelled=None):
        self.local_account(token)  # No unauthenticated local HTTP signing oracle.
        desktop_generation = self.desktop_generation
        grant = self.rpc('prepare', token=token, device_id=device_id, code=code, mode=mode,
            networks=networks(wanted or []) if mode == 'lan' else [])
        try:
            if lease_callback is not None:
                # Publish ownership before starting ICE, not only after a
                # successful connection. Cancel can now stop exactly this
                # preparation without ending independent LAN/chat sessions.
                lease_callback(grant['lease'])
            if phase_callback is not None:
                phase_callback('secure')  # Only after the server verified both identities and access.
            task = self.p2p.start(grant['lease'], desktop_generation,
                                  cancelled=cancelled) if cancelled is not None else \
                   self.p2p.start(grant['lease'], desktop_generation)
            pair = self.p2p.run(task, 55)
            handle = secrets.token_hex(8)
            grant = grant | {'mode': mode, 'pair': pair}
            with self.proxy_lock:
                self.grants[handle] = grant
            return handle, grant
        except BaseException as error:
            with contextlib.suppress(Exception):
                self.rpc('release', lease=grant['lease'])
            if isinstance(error, (asyncio.TimeoutError, TimeoutError)):
                raise Denied(504, '加密连接超时，请确认对方在线并检查双方网络') from None
            raise

    def cancel_desktop_preparation(self, lease):
        # Private flow-owned lease only; not an HTTP signing/release oracle.
        self.p2p.run(self.p2p.cancel_preparation(lease), 7)

    def close_handle(self, handle):
        with self.proxy_lock:
            grant = self.grants.pop(handle, None)
        if grant is not None:
            self.p2p.run(self.p2p.close_lease(grant['lease']), 7)
        return {'ok': True}

    def link_closed(self, lease):
        # Expiry/logout/disconnect must close the corresponding local sockets
        # and viewer, not accumulate listeners until the whole agent exits.
        super().link_closed(lease)

    def proxy(self, grant, address=None):
        return super().proxy(grant, address)

    def native_viewer_proxy(self, grant):
        # A private Unix socket is not a localhost None-auth VNC port. Before
        # opening a device stream verify UID AND the bundled native executable.
        agent = self
        runtime = Path(os.environ.get('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}'))
        metadata = runtime.lstat()
        require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
                and not metadata.st_mode & 0o077, '桌面用户运行目录不安全', 503)
        directory = Path(tempfile.mkdtemp(prefix='remote-link-viewer-', dir=runtime))
        path = directory / 'stream'
        binary = self.fixture.parent / 'bin/remote-link-desktop'
        class Proxy(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    pid, uid, _ = struct.unpack('3i', self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    verify_native_peer(binary, pid, uid)
                    self.request.settimeout(5)
                    with agent.p2p.open_stream(grant['lease'], None) as upstream:
                        reason = bridge_tcp(self.request, upstream, agent.closed)
                        history(agent).record(grant['lease'], {
                            'mode': grant['mode'], 'incoming': False, 'reason': reason})
                except (OSError, ValueError, Denied):
                    pass
        class ProxyServer(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True
            def __init__(self):
                self.slots = threading.BoundedSemaphore(1)
                self.connections, self.connections_lock = set(), threading.Lock()
                super().__init__(str(path), Proxy)
                path.chmod(0o600)
            def process_request(self, request, peer):
                if not self.slots.acquire(False):
                    self.shutdown_request(request)
                    return
                with self.connections_lock:
                    self.connections.add(request)
                try:
                    super().process_request(request, peer)
                except BaseException:
                    with self.connections_lock:
                        self.connections.discard(request)
                    self.slots.release()
                    raise
            def process_request_thread(self, request, peer):
                try:
                    super().process_request_thread(request, peer)
                finally:
                    with self.connections_lock:
                        self.connections.discard(request)
                    self.slots.release()
            def handle_error(self, *_args):
                pass
            def server_close(self):
                super().server_close()
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
                with contextlib.suppress(OSError):
                    directory.rmdir()
        server = None
        serving = False
        try:
            with self.proxy_lock:
                cache = self.lease_proxies.setdefault(grant['lease'], {})
                require('native-viewer' not in cache and len(self.proxies) < 32, '远控窗口数量已达上限', 429)
                server = ProxyServer()
                # Publish only after the accept loop can be shut down. A failed
                # thread start must not leave a cached server whose shutdown()
                # waits forever, nor an abandoned private socket directory.
                threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True).start()
                serving = True
                cache['native-viewer'] = server
                self.proxies.append(server)
            if not self.p2p.run(self.p2p.lease_open(grant['lease']), 2):
                self.link_closed(grant['lease'])
                raise Denied(409, '远程控制已经结束')
            return path
        except BaseException:
            if server is not None and not serving:
                server.server_close()
            elif server is None:
                with contextlib.suppress(OSError):
                    path.unlink()
                with contextlib.suppress(OSError):
                    directory.rmdir()
            with self.proxy_lock:
                if not self.lease_proxies.get(grant['lease']):
                    self.lease_proxies.pop(grant['lease'], None)
            raise

    def connect(self, token, device_id, code, mode, wanted=None, auto_session=None, quality=7):
        require(type(quality) is int and quality in (4, 7, 9), '会话画质无效', 400)
        handle, grant = self.establish(token, device_id, code, mode, wanted)
        try:
            if mode == 'chat':
                return {'ok': True, 'message': '加密聊天已连接'}
            if mode == 'lan':
                return self.connect_lan(grant, auto_session)
            require(mode in ('desktop', 'desktop-view'), '此入口只打开远程桌面', 400)
            return self.open_prepared_desktop(handle, quality, ui_owner=hashlib.sha256(token.encode()).digest())
        except BaseException:
            self.close_handle(handle)
            raise

    def open_prepared_desktop(self, handle, quality, control=None, clipboard=None, ui_owner=None):
        require(type(quality) is int and quality in (4, 7, 9), '会话画质无效', 400)
        with self.proxy_lock:
            grant = self.grants.get(handle)
        require(grant is not None and grant['mode'] in ('desktop', 'desktop-view'),
                '远程桌面授权已结束，请重新连接', 409)
        mode, device_id = grant['mode'], grant['device_id']
        control = mode != 'desktop-view' if control is None else control
        clipboard = mode != 'desktop-view' if clipboard is None else clipboard
        require(type(control) is bool and type(clipboard) is bool and
                (control or not clipboard) and
                (mode != 'desktop-view' or not control and not clipboard), '会话权限超出授权范围', 403)
        try:
            # Recheck lease revocation before creating a viewer. No second
            # verification code consumption or replacement grant is needed.
            require(self.p2p.run(self.p2p.lease_open(grant['lease']), 2), '加密连接已结束', 409)
            with self.proxy_lock:
                require(sum(process.poll() is None for process in self.apps) < 8, '请先关闭已有远程窗口', 429)
            path = self.native_viewer_proxy(grant)
            environment = os.environ.copy()
            environment['LD_LIBRARY_PATH'] = str(self.fixture / self.configuration['tools'] / 'usr/lib/x86_64-linux-gnu')
            argv = native_viewer_command(self.fixture.parent / 'bin/remote-link-desktop', path, device_id,
                                         read_only=not control, quality=quality)
            if not clipboard:
                argv.append('--viewer-no-clipboard')
            process = subprocess.Popen(argv, env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            process._remote_link_native_viewer = True
            process._remote_link_device_id = device_id
            process._remote_link_mode = mode
            process._remote_link_quality = quality
            process._remote_link_ui_owner = ui_owner
            with self.proxy_lock:
                self.apps.append(process)
                self.lease_apps[grant['lease']] = process
            if not self.p2p.run(self.p2p.lease_open(grant['lease']), 2):
                self.link_closed(grant['lease'])
                raise Denied(409, '远程控制已经结束')
            def reap():
                code = process.wait()
                with self.proxy_lock:
                    if process in self.apps:
                        self.apps.remove(process)
                cleanup = getattr(process, '_remote_link_cleanup_requested', False) is True
                self.last_viewer_exit = {'return_code': code, 'at': int(time.time()),
                                        'cleanup_requested': cleanup}
                reason = 'viewer_cleanup' if cleanup else \
                    'viewer_closed' if code == 0 else 'viewer_signal' if code < 0 else 'viewer_failed'
                history(self).record(grant['lease'], {'mode': mode, 'incoming': False,
                                                     'reason': reason, 'return_code': code})
                with contextlib.suppress(Exception):
                    self.close_handle(handle)
            threading.Thread(target=reap, daemon=True).start()
            # A successful Popen is not a usable desktop. Catch immediate
            # loader/display failures before returning a success notification.
            try:
                process.wait(timeout=0.3)
            except subprocess.TimeoutExpired:
                pass
            else:
                raise Denied(502, '远程桌面窗口启动后立即退出，控制连接已结束，请重试')
            return {'ok': True, 'message': '远程桌面窗口已打开，正在连接对方'}
        except BaseException:
            self.close_handle(handle)
            raise

    def viewer_action(self, values, peer_pid, peer_uid):
        require(set(values) == {'op', 'action'} and values.get('action') in ('reconnect', 'workspace'),
                '远控窗口操作无效', 400)
        verify_native_peer(self.fixture.parent / 'bin/remote-link-desktop', peer_pid, peer_uid)
        with self.proxy_lock:
            process = next((process for process in self.apps if process.pid == peer_pid and
                getattr(process, '_remote_link_native_viewer', False) is True and process.poll() is None), None)
            require(process is not None, '远控窗口已结束', 409)
            self.viewer_navigation = {'request_id': secrets.token_hex(16), 'action': values['action'],
                'device_id': process._remote_link_device_id, 'mode': process._remote_link_mode,
                'quality': process._remote_link_quality, 'owner': process._remote_link_ui_owner,
                'deadline': time.monotonic() + 30}
        # This is navigation only: no renewed access, key, login or automatic
        # desktop launch. The main window still requires a new authorization.
        return {'ok': True}

    def diagnostic(self, values):
        op = values.get('op')
        if op == 'health':
            from recovery_diagnostics import snapshot
            credentials = self.device_credentials
            with credentials.lock:
                valid = bool(credentials.token and credentials.clock() < credentials.expires)
            return {'ok': True, 'device_id': self.identity, 'physical': self.interface,
                    'process_id': os.getpid(),
                    'credential_valid': valid,
                    'device_registration': snapshot(self, time.monotonic()),
                    'active_connections': len(self.p2p.links) if self.p2p is not None else 0}
        if op == 'stun':
            from aioice import stun
            packet = stun.Message(stun.Method.BINDING, stun.Class.REQUEST)
            with self.physical_socket('udp') as stream:
                stream.settimeout(5)
                stream.sendto(bytes(packet), (self.transport.server_ip, 34780))
                data, source = stream.recvfrom(512)
                reply = stun.parse_message(data)
                require(source == (self.transport.server_ip, 34780) and reply.transaction_id == packet.transaction_id,
                        'STUN 响应身份不符', 502)
                return {'ok': True, 'public_address': reply.attributes['XOR-MAPPED-ADDRESS'], 'nic': self.interface['name']}
        if op == 'network-diagnostics':
            return self.network_diagnostics.run()
        if op == 'login':
            return self.login_test()
        if op == 'session-refresh':
            # Private owner-only acceptance diagnostic: never returns a token.
            return self.account_tick(force=True)
        if op == 'session-status':
            with self.account_lock, self.session_lock:
                return {'ok': True, 'logged_in': self.auto_token is not None,
                        'expires_at': self.account_session_expiry,
                        'renewals': self.account_renew_count, 'renewal_state': self.account_renew_error,
                        'restart_recovery': getattr(getattr(self, 'recovery', None), 'state', 'unavailable')}
        if op == 'preferences':
            return self.prefs_test(values)
        if op == 'status':
            result = self.status(self.auto_token)
            result.pop('verification_code', None)
            result['last_p2p_failure'] = getattr(self, 'last_p2p_failure', None)
            result['last_connection_close'] = getattr(self, 'last_connection_close', None)
            result['last_viewer_exit'] = getattr(self, 'last_viewer_exit', None)
            result['connection_close_history'] = history(self).snapshot()
            result['device_credential_epoch'] = self.device_credentials.epoch
            stamp = getattr(self, 'last_coordinator_heartbeat', None)
            result['coordinator_heartbeat_age_seconds'] = round(max(0, time.monotonic() - stamp), 2) if stamp else None
            result['desktop_service'] = self.capture.snapshot()
            result['advertisement_status'] = self.advertisement.snapshot()
            return result
        if op == 'connect':
            handle, grant = self.establish(self.auto_token, values.get('device_id'), values.get('code', ''),
                values.get('mode'), values.get('networks'))
            return {'ok': True, 'handle': handle, 'pair': grant['pair'], 'mode': grant['mode']}
        if op == 'close':
            return self.close_handle(values.get('handle'))
        if op == 'proxy':
            grant = self.grants[values['handle']]
            address = (values['host'], values['port']) if grant['mode'] == 'lan' else None
            return {'ok': True, 'port': self.proxy(grant, address), 'host_key': grant['host_key']}
        if op == 'ssh':
            grant = self.grants[values['handle']]
            require(grant['mode'] == 'ssh', '需要 SSH 连接授权')
            user = values.get('user')
            require(isinstance(user, str) and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user), 'SSH 用户名无效', 400)
            hosts = self.state / ('known-' + values['handle'])
            private_write(hosts, grant['device_id'] + ' ' + grant['host_key'] + '\n')
            port = self.proxy(grant)
            result = subprocess.run(['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes',
                '-o', 'IdentityAgent=none', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=' + str(hosts), '-o', 'HostKeyAlias=' + grant['device_id'],
                '-o', 'ConnectTimeout=15', '-i', str(self.state / 'client'), '-p', str(port),
                user + '@127.0.0.1', "printf 'REMOTE_LINK_REAL_SSH_OK\\n'; id -un"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=22)
            require(result.returncode == 0 and b'REMOTE_LINK_REAL_SSH_OK\n' in result.stdout,
                    '真正的 SSH 密钥登录或执行命令失败', 502)
            return {'ok': True, 'key_login': True, 'executed_on': result.stdout.decode().splitlines()[-1]}
        if op == 'probe-start':
            environment = os.environ.copy()
            display, xauthority = resolve_x11_environment(self.configuration, environment)
            environment['DISPLAY'] = display
            environment['XAUTHORITY'] = xauthority
            if not getattr(self, 'probe_child', None) or self.probe_child.poll() is not None:
                argv = [sys.executable, '--probe', str(self.state)] if getattr(sys, 'frozen', False) else \
                    [sys.executable, str(Path(__file__).with_name('probe_window.py')), str(self.state)]
                self.probe_child = self.start_child(argv, 'probe.log', environment, critical=False)
            private_write(self.state / 'probe-command.json', json.dumps({'nonce': secrets.token_hex(8),
                'op': 'reset-input'}))
            return {'ok': True}
        if op == 'probe-state':
            return {'ok': True, **json.loads((self.state / 'probe.json').read_text())}
        if op == 'probe-stop':
            child = getattr(self, 'probe_child', None)
            if child is not None and child.poll() is None:
                child.terminate()
                child.wait(timeout=4)
            return {'ok': True}
        if op == 'probe-clipboard':
            marker = values.get('marker')
            require(isinstance(marker, str) and re.fullmatch(r'rl-test-[a-f0-9]{32}', marker), '只允许合成测试文字', 400)
            private_write(self.state / 'probe-command.json', json.dumps({'nonce': secrets.token_hex(8),
                'op': 'set-clipboard' if values.get('set') is True else 'expect-clipboard', 'marker': marker}))
            return {'ok': True}
        if op == 'desktop-probe':
            from rfb import RFB
            grant = self.grants[values['handle']]
            require(grant['mode'] == 'desktop', '需要桌面授权')
            with self.p2p.open_stream(grant['lease']) as stream:
                stream.settimeout(12)
                reader = RFB(stream)
                pixels = reader.update()
                color = b'\xdd\x5d\x16'
                matches = sum(pixels[offset:offset+3] == color for offset in range(0, len(pixels), 4))
                require(matches > 1000, '没有捕获到真实桌面的专用测试色块', 502)
                reader.pointer(135, 255, True)
                reader.pointer(135, 255, False)
                time.sleep(0.5)  # let the owned Tk focus event complete first
                reader.text('p2p-keyboard-ok')
                time.sleep(0.3)
                return {'ok': True, 'captured_test_pixels': matches, 'input_sent': True,
                    'screen': [reader.width, reader.height]}
        if op == 'clipboard-send':
            from rfb import RFB
            with self.p2p.open_stream(self.grants[values['handle']]['lease']) as stream:
                reader = RFB(stream)
                reader.clipboard(values['marker'])
                time.sleep(1)
                return {'ok': True}
        if op == 'clipboard-receive':
            from rfb import RFB
            with self.p2p.open_stream(self.grants[values['handle']]['lease']) as stream:
                reader = RFB(stream)
                return {'ok': reader.clipboard_matches(values['marker'])}
        if op == 'get':
            grant = self.grants[values['handle']]
            address = (values['host'], values['port']) if grant['mode'] == 'lan' else None
            path = values.get('path', '/')
            require(isinstance(path, str) and path.startswith('/') and len(path) < 2048 and
                    not any(c in path for c in '\r\n '), '网站路径无效', 400)
            with self.p2p.open_stream(grant['lease'], address) as stream:
                host = values['host'] if address else '127.0.0.1'
                stream.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
                response = http.client.HTTPResponse(stream)
                response.begin()
                body = response.read(2_097_153)
                require(len(body) <= 2_097_152, '响应过大', 413)
                return {'ok': True, 'status': response.status, 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()}
        if op == 'chat-send':
            self.rpc('status', token=self.auto_token)
            self.p2p.run(self.p2p.chat_send(values['chat_id'], values['text'], values['burn'], values.get('message_id')), 8)
            return {'ok': True}
        if op == 'chat-read':
            self.rpc('status', token=self.auto_token)
            self.p2p.run(self.p2p.chat_read(values['chat_id'], values['id']), 8)
            return {'ok': True}
        if op == 'code':
            # Only private owner-credential-checked IPC, never public HTTP.
            return {'ok': True, 'code': self.code}
        raise Denied(404, '未知本地测试命令')


class Control(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    def __init__(self, path, agent):
        self.agent, self.slots = agent, threading.BoundedSemaphore(4)
        super().__init__(str(path), ControlHandler)
        os.chmod(path, 0o600)
    def process_request(self, request, address):
        _pid, uid, _gid = struct.unpack('3i', request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != os.getuid() or not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        super().process_request(request, address)
    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()
    def handle_error(self, *_args):
        pass


class ControlHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            values = receive(self.request)
            require(len(json.dumps(values).encode()) <= 8192, '命令过大', 413)
            if values.get('op') in ('resume-session', 'viewer-action', 'shutdown-native'):
                pid, uid, _gid = struct.unpack('3i', self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if values['op'] == 'viewer-action':
                    result = self.server.agent.viewer_action(values, pid, uid)
                elif values['op'] == 'shutdown-native':
                    result = self.server.agent.shutdown_native(values, pid, uid)
                else:
                    result = self.server.agent.resume_session(values, pid, uid)
            else:
                result = self.server.agent.diagnostic(values)
            send(self.request, result)
        except Denied as error:
            send(self.request, {'ok': False, 'status': error.status, 'error': error.message})
        except (OSError, ValueError, KeyError, TypeError, TimeoutError, asyncio.TimeoutError):
            send(self.request, {'ok': False, 'status': 502, 'error': '真实 P2P 或本机服务不可用；没有中继回退'})


def account_handler(agent):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass
        def do_request(self):
            status, value = 502, {'error': '账户服务暂不可用'}
            try:
                host = self.headers.get('Host')
                require(self.headers.get_all('Host', []) == [host] and host in ('127.0.0.1:32116', 'localhost:32116') and
                    self.headers.get('Origin') in (None, 'http://' + host), '拒绝跨来源账户请求')
                require(not self.headers.get('Transfer-Encoding'), '请求格式无效', 400)
                lengths = self.headers.get_all('Content-Length', [])
                require(len(lengths) <= 1, '长度无效', 400)
                size = int(lengths[0]) if lengths else 0
                require(0 <= size <= 8192, '请求过大', 413)
                self.connection.settimeout(5)
                body = json.loads(self.rfile.read(size)) if size else None
                status, value, _tls = agent.transport.request(self.command, self.path, body,
                    self.headers.get('Authorization', '').removeprefix('Bearer ') or None)
                if self.command == 'GET' and self.path == '/v1/advertisement' and status == 200:
                    value = ui_descriptor(value)
            except Denied as error:
                status, value = error.status, {'error': error.message}
            except (OSError, ValueError, http.client.HTTPException):
                pass
            data = json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST = do_DELETE = do_request
    return Handler


def run(path, startup=None):
    from startup import Startup
    startup = startup or Startup()
    os.umask(0o077)
    startup.at('configuration')
    cfg = load(path)
    stopped = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopped.set())
    transport = None
    def prepare_transport():
        nonlocal transport
        transport = PhysicalTransport(cfg)
    if not startup.network('physical_network', prepare_transport, stopped):
        return
    startup.at('initialization')
    agent = RealAgent(cfg, transport=transport)
    servers = []
    serving_servers = []
    agent.stop_requested = stopped
    socket_path = agent.state / 'control.sock'
    try:
        if not startup.network('device_registration', agent.register_current_device, stopped):
            return
        private_write(agent.state / 'public-identity.json', json.dumps(
            {'device_id': agent.identity, 'device_key': agent.device.public}))
        def initialize_password():
            # A long outage between hello and code publication can outlive
            # the short device credential. Re-register through the SAME
            # signed path; never extend or reuse an expired credential.
            credentials = agent.device_credentials
            if credentials.clock() >= credentials.expires or agent.registration_needed.is_set():
                agent.register_current_device()
            agent.rotate()
        if not startup.network('temporary_password', initialize_password, stopped):
            return
        startup.at('local_services')
        agent.start_services()
        startup.at('p2p_engine')
        agent.p2p = Engine(agent)
        startup.at('account_recovery')
        agent.recovery.tick()
        startup.at('local_api')
        if socket_path.exists():
            require(socket_path.is_socket() and socket_path.stat().st_uid == os.getuid(), '控制 socket 无效', 500)
            socket_path.unlink()
        servers.append(Control(socket_path, agent))
        for port, handler in [(32119, local_handler(agent)), (32116, account_handler(agent))]:
            server = http.server.ThreadingHTTPServer(('127.0.0.1', port), handler)
            server.daemon_threads = True
            servers.append(server)
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            serving_servers.append(server)
        startup.at('ready')
        print('[REAL] 真实电脑代理已就绪：物理网卡绑定；P2P 不提供中继；配置和密钥保留', flush=True)
        failures = 0
        while not stopped.wait(2):
            if not all(child.poll() is None for child in agent.children):
                raise RuntimeError('isolated ssh service stopped')
            agent.capture.tick()
            agent.notifications.tick(agent)
            agent.account_tick(allow_network=False)
            if not agent.registration_tick():
                continue
            agent.recovery.tick()
            agent.account_tick()
            try:
                heartbeat = agent.account_heartbeat()
                agent.last_coordinator_heartbeat = time.monotonic()
                failures = 0
                if heartbeat['code_consumed'] or agent.code_until <= time.monotonic():
                    agent.rotate()
                agent.auto_tick()
            except (OSError, Denied):
                failures += 1
                if failures == 3:
                    print('[REAL] 协调服务暂不可用，将在已验证授权的有效期内重试；没有 VPN／中继回退', flush=True)
    finally:
        agent.closed.set()
        if agent.p2p:
            agent.p2p.close()
        for server in servers:
            # BaseServer.shutdown waits for serve_forever to exit. Calling
            # it on a bound-but-unstarted server deadlocks after a later
            # bind/thread-start failure and hides the original startup error.
            if server in serving_servers:
                server.shutdown()
            server.server_close()
        for proxy in agent.proxies:
            proxy.shutdown()
            proxy.server_close()
        if hasattr(agent, 'site'):
            if getattr(agent, 'site_started', False):
                agent.site.shutdown()
            agent.site.server_close()
        for child in agent.apps + agent.children + agent.capture_children:
            if child.poll() is None:
                child.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=3)
        for log in agent.log_files:
            log.close()
        socket_path.unlink(missing_ok=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('config', nargs='?')
    parser.add_argument('--control', nargs=2, metavar=('DIRECTORY', 'JSON'))
    parser.add_argument('--probe', metavar='DIRECTORY')
    parser.add_argument('--net-helper', metavar='ROOT_CONFIG')
    parser.add_argument('--net-helper-cleanup', metavar='ROOT_CONFIG')
    parser.add_argument('--install-net-helper', metavar='BUNDLE')
    parser.add_argument('--egress-helper', metavar='ROOT_CONFIG')
    parser.add_argument('--install-egress-helper', metavar='BUNDLE')
    parser.add_argument('--enable-egress-startup', action='store_true')
    parser.add_argument('--advertisement-decode', nargs=2, metavar=('FILE', 'KIND'))
    parser.add_argument('--launch-desktop', metavar='PUBLIC_PACKAGE')
    args = parser.parse_args()
    if args.launch_desktop or not any((args.config, args.control, args.probe, args.net_helper,
            args.net_helper_cleanup, args.install_net_helper, args.egress_helper,
            args.install_egress_helper, args.advertisement_decode)) and \
            Path(sys.executable).resolve().is_relative_to('/usr/lib/remote-link'):
        from first_install import main as launch_installed
        sys.exit(launch_installed(args.launch_desktop or '/usr/lib/remote-link'))
    if args.egress_helper:
        from egress_helper import run as egress_run
        egress_run(args.egress_helper)
        sys.exit(0)
    if args.install_egress_helper:
        from install_egress import install as egress_install
        egress_install(args.install_egress_helper, enable=args.enable_egress_startup)
        sys.exit(0)
    if args.advertisement_decode:
        from advertising import decoder_main
        decoder_main(*args.advertisement_decode)
        sys.exit(0)
    if args.net_helper or args.net_helper_cleanup:
        from lan_helper import run as helper_run
        helper_run(args.net_helper or args.net_helper_cleanup, cleanup=bool(args.net_helper_cleanup))
        sys.exit(0)
    if args.install_net_helper:
        from install_helper import install
        install(args.install_net_helper)
        sys.exit(0)
    if args.probe:
        from probe_window import main
        main(args.probe)
        sys.exit(0)
    if args.control:
        from control import request
        result = request(args.control[0], json.loads(args.control[1]))
        if 'code' in result:
            raise ValueError('禁止把一次性验证码打印到命令日志')
        print(json.dumps(result, ensure_ascii=False))
        sys.exit(0 if result.get('ok') else 1)
    if not args.config:
        parser.error('需要客户端配置路径')
    from startup import Startup, CONFIG_EXIT
    startup = Startup()
    try:
        run(args.config, startup)
    except (OSError, ValueError, KeyError, Denied, subprocess.SubprocessError, RuntimeError) as error:
        startup.report(error)
        sys.exit(CONFIG_EXIT if startup.stage != 'ready' else 1)
