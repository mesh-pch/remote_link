"""One bounded native connection wizard, backed by real authorization and ICE.

The UI receives only an opaque attempt id and a phase. Grants, keys, account
tokens and verification codes never appear in progress or persisted UI state.
"""
import hashlib
import re
import threading
import time
from wire import Denied, require

PREPARATION_SECONDS = 120


class DesktopFlow:
    def __init__(self, agent, clock=time.monotonic):
        self.agent, self.clock = agent, clock
        self.lock = threading.RLock()
        self.current = None
        self.cancelled = {}

    @staticmethod
    def validate(attempt_id):
        require(isinstance(attempt_id, str) and re.fullmatch(r'[a-f0-9]{32}', attempt_id),
                '连接窗口标识无效', 400)

    @staticmethod
    def owner(token):
        require(isinstance(token, str) and bool(token), '连接窗口尚未认证', 401)
        return hashlib.sha256(token.encode()).digest()

    def _alive(self, attempt_id):
        current = self.current
        require(current is not None and current['attempt_id'] == attempt_id and
                self.clock() < current['deadline'] and
                current['generation'] == self.agent.desktop_generation,
                '连接准备已取消或过期，请重新连接', 409)
        return current

    def begin(self, token, attempt_id, device_id, code, mode, client_id):
        self.agent.local_account(token)
        self.validate(attempt_id)
        require(mode in ('desktop', 'desktop-view'), '此入口只准备远程桌面', 400)
        require(isinstance(device_id, str) and re.fullmatch(r'[0-9]{9}', device_id),
                '设备 ID 必须为 9 位数字', 400)
        self.agent.desktop_clients.touch(client_id)
        self.status(token)  # Reclaim an expired preparation before accepting another.
        with self.lock:
            now = self.clock()
            self.cancelled = {key: until for key, until in self.cancelled.items() if until > now}
            require(attempt_id not in self.cancelled, '连接准备已取消', 409)
            require(self.current is None, '请先完成或取消当前连接', 409)
            self.current = {'attempt_id': attempt_id, 'device_id': device_id, 'mode': mode,
                            'owner': self.owner(token), 'phase': 'verifying', 'handle': None,
                            'lease': None, 'cancelled': threading.Event(),
                            'error': None, 'deadline': now + PREPARATION_SECONDS,
                            'generation': self.agent.desktop_generation}
        try:
            threading.Thread(target=self._prepare, args=(token, attempt_id, device_id, code, mode),
                             name='remote-link-desktop-prepare', daemon=True).start()
        except BaseException:
            self.cancel(token, attempt_id)
            raise
        return {'ok': True, 'attempt_id': attempt_id}

    def _prepare(self, token, attempt_id, device_id, code, mode):
        handle = None
        try:
            def phase(value):
                with self.lock:
                    self._alive(attempt_id)['phase'] = value
            def received_lease(lease):
                with self.lock:
                    self._alive(attempt_id)['lease'] = lease
            with self.lock:
                cancellation = self._alive(attempt_id)['cancelled']
            handle, _grant = self.agent.establish(token, device_id, code, mode,
                phase_callback=phase, lease_callback=received_lease, cancelled=cancellation)
            with self.lock:
                current = self._alive(attempt_id)
                current.update(phase='ready', handle=handle)
                handle = None  # The bounded flow now owns its authorized lease.
        except Exception as error:
            with self.lock:
                if self.current is not None and self.current['attempt_id'] == attempt_id:
                    self.current.update(phase='error', error=(error.message if isinstance(error, Denied)
                                        else '连接准备失败，请检查对方状态和网络'),
                                        deadline=min(self.current['deadline'], self.clock() + 30))
        finally:
            if handle is not None:
                self.agent.close_handle(handle)

    def status(self, token):
        owner, handle, lease = self.owner(token), None, None
        with self.lock:
            current = self.current
            if current is None:
                return None
            if self.clock() >= current['deadline'] or current['generation'] != self.agent.desktop_generation:
                current['cancelled'].set()
                lease = current['lease'] if current['handle'] is None else None
                handle, self.current = current['handle'], None
                value = None
            else:
                if current['owner'] != owner:
                    return None
                if current['phase'] == 'ready' and hasattr(self.agent, 'grants'):
                    with self.agent.proxy_lock:
                        live = current['handle'] in self.agent.grants
                    if not live:
                        current.update(phase='error', error='加密连接已结束，请重新连接', handle=None)
                value = {key: current[key] for key in ('attempt_id', 'device_id', 'mode', 'phase', 'error')}
                value['expires_in'] = max(0, int(current['deadline'] - self.clock()))
        if handle is not None:
            self.agent.close_handle(handle)
        elif lease is not None:
            self.agent.cancel_desktop_preparation(lease)
        return value

    def reset(self):
        """Local logout/account switch: no former owner's wizard can survive."""
        with self.lock:
            current, self.current = self.current, None
            if current is None:
                return
            current['cancelled'].set()
            handle, lease = current['handle'], current['lease']
        if handle is not None:
            self.agent.close_handle(handle)
        elif lease is not None:
            self.agent.cancel_desktop_preparation(lease)

    def cancel(self, token, attempt_id):
        self.agent.local_account(token)
        self.validate(attempt_id)
        owner, handle, lease = self.owner(token), None, None
        with self.lock:
            current = self.current
            if current is not None and current['attempt_id'] == attempt_id:
                require(current['owner'] == owner, '连接窗口不属于当前账户', 403)
                current['cancelled'].set()
                lease = current['lease'] if current['handle'] is None else None
                handle, self.current = current['handle'], None
            # Handles a cancel which overtook the begin HTTP request. Bounded
            # tombstones stop a delayed worker from reviving that same wizard.
            self.cancelled[attempt_id] = self.clock() + PREPARATION_SECONDS
            while len(self.cancelled) > 32:
                del self.cancelled[next(iter(self.cancelled))]
        if handle is not None:
            self.agent.close_handle(handle)
        elif lease is not None:
            self.agent.cancel_desktop_preparation(lease)
        return {'ok': True}

    def open(self, token, attempt_id, quality, control=True, clipboard=True):
        self.agent.local_account(token)
        self.validate(attempt_id)
        require(type(quality) is int and quality in (4, 7, 9), '会话画质无效', 400)
        require(type(control) is bool and type(clipboard) is bool, '会话权限无效', 400)
        require(control or not clipboard, '只查看会话不能启用剪贴板', 403)
        with self.lock:
            current = self._alive(attempt_id)
            require(current['owner'] == self.owner(token), '连接窗口不属于当前账户', 403)
            require(current['phase'] == 'ready' and current['handle'] is not None,
                    '加密连接尚未就绪', 409)
            require(current['mode'] != 'desktop-view' or not control and not clipboard,
                    '只查看授权不能启用控制或剪贴板', 403)
            handle = current['handle']
            current['phase'] = 'opening'
        try:
            result = self.agent.open_prepared_desktop(handle, quality, control=control, clipboard=clipboard,
                                                      ui_owner=self.owner(token))
            with self.lock:
                self._alive(attempt_id)
                self.current = None
            return result
        except BaseException:
            self.cancel(token, attempt_id)
            raise
