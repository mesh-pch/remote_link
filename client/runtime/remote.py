"""Client-owned device agent and local API; no account database or coordinator."""
import asyncio
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from wire import (Denied, require, exact, receive, send, valid_key, private_write,
                  NODES, PORTS, CODE_SECONDS, MAX_FRAME, LOCAL_FRAME)
from identity import Identity, PeerPins, fingerprint, networks, public_key, subset, verify_description
from lifecycle import DesktopClients
from credentials import ClientCredentials
from stream_adapter import bridge_tcp

CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'


def temporary_password_digest(code, salt):
    return hashlib.scrypt(code.encode('ascii'),
        salt=b'Remote-Link/Temporary-Password/v1\0' + bytes.fromhex(salt),
        n=16384, r=8, p=1, dklen=32, maxmem=32 * 1024 * 1024).hex()


def new_temporary_password():
    # Uniform CSPRNG samples; rejection ensures BOTH classes without fixing
    # any character's position. Never reuse the numeric email OTP generator.
    while True:
        value = ''.join(secrets.choice(CODE_ALPHABET) for _ in range(8))
        if any(c.isalpha() for c in value) and any(c.isdigit() for c in value):
            return value

def desktop_viewer_command(port):
    require(type(port) is int and 1024 <= port <= 65535, "本机桌面端口无效", 500)
    # Text clipboard belongs to this explicitly authorized P2P desktop only.
    # Do not forward primary selections (merely highlighting text) or files.
    return ["xtigervncviewer", "-Shared=1", "-SecurityTypes=None", "-RemoteResize=0",
            # The viewer sees a loopback TCP proxy, not the WAN P2P link.
            # Explicit Tight encoding avoids loopback-driven raw selection.
            "-AutoSelect=0", "-PreferredEncoding=Tight", "-CustomCompressLevel=1",
            "-CompressLevel=2", "-QualityLevel=7", "-NoJPEG=0",
            "-SendClipboard=1", "-AcceptClipboard=1", "-SendPrimary=0", "-SetPrimary=0",
            "-MaxCutText=262144", "127.0.0.1::" + str(port)]

class Agent:
    def __init__(self, node, fixture, state, transport=None):
        require(isinstance(node, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", node), "设备名称无效", 500)
        require(transport is not None, "必须使用物理网卡传输，不允许隐式回退", 500)
        self.node, self.fixture, self.state = node, Path(fixture), Path(state)
        self.state.mkdir(mode=0o700, exist_ok=True)
        require(not self.state.is_symlink(), "代理状态目录不能是符号链接", 500)
        self.context = transport.context
        self.lock = threading.RLock()
        self.proxies, self.apps, self.children = [], [], []
        self.grants, self.lease_proxies, self.lease_apps = {}, {}, {}
        self.proxy_lock = threading.RLock()
        self.desktop_clients = DesktopClients()
        self.desktop_generation = 0
        from desktop_flow import DesktopFlow
        self.desktop_flow = DesktopFlow(self)
        self.closed = threading.Event()
        self.code, self.code_until, self.identity = None, 0, None
        self.device = Identity(self.state / "device.ed25519")
        from device_bootstrap import node_name
        self.first_install = self.node == node_name(self.device.public)
        if self.first_install:
            require(not (self.fixture / "agent-key").exists(), '新安装不得携带共享登记密钥', 500)
            self.key = None
        else:
            self.key = (self.fixture / "agent-key").read_text().strip()
        self.device_credentials = ClientCredentials(self.device)
        self.authorization_key = None
        self.peer_pins = PeerPins(self.state / "peer-keys.json")
        self.p2p, self.lan = None, None
        from chat import ChatHub
        self.chat = ChatHub()
        self.lan_lock = threading.RLock()
        self.session_lock = threading.RLock()
        self.auto_token = None  # Only in memory, never written to device state.
        self.auto_account_id = None
        self.selected_lan_target = None
        self.lan_connected_target = None
        self.lan_connected_networks = None
        self.auto_generation = 0
        self.auto_busy = False
        self.auto_paused = False
        self.auto_next = 0.0
        self.auto_state = "login_required"
        self.excluded = []
        import ipaddress
        for interface in json.loads(subprocess.check_output(["ip", "-j", "-4", "addr"], text=True)):
            # Never export virtual/VPN/control interfaces by default.
            physical = (Path("/sys/class/net") / interface["ifname"] / "device").exists()
            if interface["ifname"] != "lo" and not physical:
                for item in interface.get("addr_info", []):
                    if item.get("family") == "inet":
                        self.excluded.append(ipaddress.ip_network(f"{item['local']}/{item['prefixlen']}", strict=False))
        self.network_config = self.state / "networks.json"
        require(not self.network_config.is_symlink(), "网段配置不能是符号链接", 500)
        self.requested_networks = networks(json.loads(self.network_config.read_text())) if self.network_config.exists() else []
        self.lan_target_config = self.state / 'lan-target.json'
        from auto_lan import load_preference
        self.lan_preference = load_preference(self.lan_target_config)
        self.interface = transport.interface
        for key in ("host", "client"):
            path = self.state / key
            require(not path.is_symlink(), "SSH 密钥不能是符号链接", 500)
            if not path.exists():
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", node,
                                "-f", str(path)], check=True)
        private_write(self.state / "authorized_keys", "")
        self.ssh_key = (self.state / "client.pub").read_text().strip()
        self.host_key = (self.state / "host.pub").read_text().strip()
        self.allowed_keys = set()

    def rpc(self, op, **values):
        sent_credential = None
        def exchange(request):
            nonlocal sent_credential
            token = request.get('credential')
            sent_credential = ((request.get('credential_epoch'), hashlib.sha256(token.encode('ascii')).digest())
                               if isinstance(token, str) else None)
            return self.exchange(request)
        if op in ('challenge', 'hello'):
            started = time.monotonic()
            request = {'op': op, 'node': self.node, **values}
            if getattr(self, 'first_install', False):
                if op == 'challenge':
                    from credentials import signed
                    request = signed(self.device, request)
            else:
                request['agent_key'] = self.key
            result = exchange(request)
            if op == 'hello' and result.get('ok'):
                pin = self.state / 'server-authorization-key.json'
                require(public_key(result.get('authorization_key')), '授权服务器公钥无效', 502)
                require(not pin.is_symlink() and (not pin.exists() or
                    json.loads(pin.read_text()) == result['authorization_key']),
                    '授权服务器密钥已变化，拒绝静默替换，请核实服务器', 409)
                if not pin.exists():
                    private_write(pin, json.dumps(result['authorization_key']))
                self.authorization_key = result['authorization_key']
                self.device_credentials.install(result['device_credential'], started, bootstrap=True)
        else:
            result = self.device_credentials.request(self.node, op, values, exchange)
        if not result.get('ok'):
            error = Denied(result.get('status', 502), result.get('error', '实验服务不可用'),
                           registration_required=result.get('status') == 503 and result.get('registration_required') is True)
            if error.registration_required and sent_credential is not None:
                # Local correlation only: never add this to the wire, logs,
                # account state or diagnostic replies, and never retain a token.
                error.device_credential_tag = sent_credential
            raise error
        return result

    def exchange(self, request):
        raise NotImplementedError("实现必须绑定物理网卡并校验证书；禁止默认 socket")

    def physical_socket(self, kind):
        return self.transport.socket(kind)

    def rotate(self):
        code, salt = new_temporary_password(), secrets.token_hex(16)
        # Manual, consumed-code and timed refresh share admission-only
        # semantics. Explicit False also preserves sessions on older servers.
        self.rpc("code", salt=salt, digest=temporary_password_digest(code, salt), invalidate=False)
        with self.lock:
            self.code, self.code_until = code, time.monotonic() + CODE_SECONDS

    def status(self, token):
        value = self.rpc("status", token=token)
        with self.lock:
            value["verification_code"] = self.code if self.code_until > time.monotonic() else None
            value["code_seconds"] = max(0, int(self.code_until - time.monotonic()))
        value["connections"] = self.p2p.run(self.p2p.snapshot(), 3) if self.p2p else []
        value["active_connections"] = sum(item["state"] == "p2p" for item in value["connections"])
        with self.session_lock:
            with self.lan_lock:
                bound = isinstance(token, str) and isinstance(self.auto_token, str) and hmac.compare_digest(token, self.auto_token)
                value["requested_networks"] = list(self.requested_networks)
                value["lan_active"] = bool(bound and self.lan is not None)
                value["lan_state"] = ("connected" if self.lan else self.auto_state) if bound else 'login_required'
                value['lan_selected_target'] = dict(self.selected_lan_target) if bound and self.selected_lan_target else None
                value['lan_connected_target'] = dict(self.lan_connected_target) if bound and self.lan_connected_target and self.lan else None
                reconnect_needed = False
                if bound and self.lan is not None and not self.requested_networks and self.lan_connected_target:
                    from auto_lan import select_target
                    excluded = self.excluded + list(getattr(self, 'auto_excluded', []))
                    cand, _ = select_target(value.get('peers', []), [], excluded, self.lan_connected_target['device_id'])
                    if cand is not None and self.lan_connected_networks is not None and cand[1] != self.lan_connected_networks:
                        reconnect_needed = True
            if reconnect_needed:
                self.auto_generation += 1
                self.disconnect_lan()
                self.auto_next = 0.0
                value['lan_active'] = False
                value['lan_state'] = 'connecting'
                value['lan_connected_target'] = None
        value["chat"] = self.chat.snapshot() if token else {"channels": [], "messages": []}
        value['desktop_available'] = self.desktop_available()
        value['account_session_ready'] = self.auto_token is not None
        return value

    def desktop_available(self):
        return False  # Platform capture must explicitly report readiness.

    def bind(self, token, installation_id, **options):
        changed = False
        with self.session_lock:
            result = self.rpc("bind", token=token, installation_id=installation_id, **options)
            if token != self.auto_token:
                account_id = result.get('account_id')
                require(type(account_id) is int and 0 < account_id < 2**63,
                        '协调服务版本不支持内网目标选择，请更新服务', 502)
                changed = True
                self.desktop_clients.reset()
                self.auto_generation += 1
                self.auto_token = token
                self.auto_account_id = account_id
                saved = self.lan_preference
                self.selected_lan_target = ({'device_id': saved['device_id'], 'name': saved['name']}
                    if saved and saved['account_id'] == account_id and saved['device_id'] != self.identity else None)
                self.auto_paused = False
                self.auto_next = 0.0
                self.auto_state = "waiting"
                if self.lan:
                    self.disconnect_lan()
        if changed:
            self.desktop_flow.reset()
        return result

    def unbind(self):
        with self.session_lock:
            self.auto_token = None
            self.auto_account_id = None
            self.selected_lan_target = None
            self.desktop_clients.reset()
            self.auto_generation += 1
            self.auto_state = "login_required"
        try:
            result = self.rpc("unbind")
        finally:
            self.disconnect_lan()
            try:
                if self.p2p:
                    self.p2p.run(self.p2p.close_all(), 8)
            finally:
                # Local logout must remove keys and close viewers even if the
                # coordinator is unavailable or closing the link fails.
                with self.lock:
                    self.allowed_keys.clear()
                    private_write(self.state / "authorized_keys", "")
                for process in list(self.apps):
                    if process.poll() is None:
                        process.terminate()
        return result

    def allow_ssh_key(self, key):
        require(valid_key(key), "公钥格式无效", 400)
        with self.lock:
            self.allowed_keys.add(key)
            private_write(self.state / "authorized_keys", "\n".join(sorted(self.allowed_keys)) + "\n")

    def configure_networks(self, value):
        parsed = networks(value)
        with self.session_lock:
            self.auto_generation += 1
            self.disconnect_lan()
            private_write(self.network_config, json.dumps(parsed) + "\n")
            self.requested_networks = parsed
            self.auto_next = 0.0
        return {"ok": True}

    def remember_lan_target(self, target):
        # Caller holds session_lock and has authenticated the account/peer.
        from auto_lan import preference
        saved = preference(self.auto_account_id, target['device_id'], target['name'])
        private_write(self.lan_target_config, json.dumps(saved, ensure_ascii=False) + '\n')
        self.lan_preference = saved
        self.selected_lan_target = {'device_id': saved['device_id'], 'name': saved['name']}

    def select_lan_target(self, token, device_id):
        require(isinstance(device_id, str) and re.fullmatch(r'[0-9]{9}', device_id),
                '设备 ID 必须为 9 位数字', 400)
        with self.session_lock:
            self.local_account(token)
            status = self.rpc('status', token=token)  # live account/expiry, never trust a UI-supplied owner
            require(status.get('lan_permission') is True, '账户没有内网访问权限')
            target = next((peer for peer in status['peers'] if peer['device_id'] == device_id), None)
            require(target is not None and device_id != self.identity, '请选择同账户的其他在线设备', 409)
            require(target.get('services') and target.get('exported_networks'), '对方尚未允许内网访问')
            changed = self.selected_lan_target is None or self.selected_lan_target['device_id'] != device_id or \
                self.lan is not None and (self.lan_connected_target is None or self.lan_connected_target['device_id'] != device_id)
            # Save first: a failed preference write must not destroy a working LAN.
            self.remember_lan_target(target)
            if changed or self.auto_paused:
                self.auto_generation += 1  # cancels old ICE jobs BEFORE disconnecting the old gateway
                self.disconnect_lan()
            self.auto_paused = False
            self.auto_next = 0.0
            self.auto_state = 'waiting'
        return {'ok': True}

    def pause_lan(self):
        with self.session_lock:
            self.auto_paused = True
            self.auto_generation += 1
            self.auto_state = "paused"
            return self.disconnect_lan()

    def resume_lan(self):
        with self.session_lock:
            self.auto_paused = False
            self.auto_next = 0.0
            self.auto_state = "waiting" if self.auto_token else "login_required"
        return {"ok": True}

    def auto_tick(self):
        with self.session_lock:
            token, generation = self.auto_token, self.auto_generation
            selected = self.selected_lan_target['device_id'] if self.selected_lan_target else None
            if not token or self.auto_paused or self.auto_busy or self.lan or time.monotonic() < self.auto_next:
                return
        try:
            status = self.rpc("status", token=token)
            from auto_lan import select_target
            excluded = self.excluded + list(getattr(self, 'auto_excluded', []))
            target, state = select_target(status["peers"], self.requested_networks, excluded, selected)
            if not status.get('lan_permission'):
                target, state = None, 'permission_denied'
        except (Denied, OSError, ValueError, KeyError):
            with self.session_lock:
                if generation == self.auto_generation:
                    self.auto_state, self.auto_next = "failed", time.monotonic() + 30
            return
        with self.session_lock:
            if generation != self.auto_generation or self.auto_paused or self.auto_busy or self.lan:
                return
            self.auto_state = state
            if target is None:
                return
            if self.selected_lan_target is None:
                # Preserve the single-device convenience, but pin it before
                # connecting: disappearance must NEVER select another gateway.
                try:
                    self.remember_lan_target(next(peer for peer in status['peers'] if peer['device_id'] == target[0]))
                except (OSError, ValueError, Denied):
                    self.auto_state, self.auto_next = 'failed', time.monotonic() + 30
                    return
            self.auto_busy = True
        def connect():
            succeeded = False
            try:
                self.connect(token, target[0], "", "lan", wanted=target[1],
                             auto_session=(token, generation))
                succeeded = True
            except Exception:
                # Never print account credentials, codes or signed signalling.
                pass
            finally:
                with self.session_lock:
                    self.auto_busy = False
                    if generation == self.auto_generation:
                        self.auto_state = "connected" if succeeded else "failed"
                        self.auto_next = time.monotonic() + (2 if succeeded else 30)
        threading.Thread(target=connect, name="remote-link-auto-lan", daemon=True).start()

    @staticmethod
    def net_request(value):
        raise NotImplementedError("内网访问必须通过本软件的授权助手")

    def link_closed(self, lease):
        # Detach bookkeeping under the lock, but never wait for a socket,
        # process or its reaper while holding it.
        with self.proxy_lock:
            servers = list(self.lease_proxies.pop(lease, {}).values())
            process = self.lease_apps.pop(lease, None)
            for handle, grant in list(self.grants.items()):
                if grant['lease'] == lease:
                    self.grants.pop(handle, None)
            for server in servers:
                if server in self.proxies:
                    self.proxies.remove(server)
            native_summary = process is not None and getattr(process, '_remote_link_native_viewer', False) is True
            if process is not None and process in self.apps and not native_summary:
                self.apps.remove(process)
        for server in servers:
            with server.connections_lock:
                sockets = list(server.connections)
            for stream in sockets:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                stream.close()
            server.shutdown()
            server.server_close()
        def stop_viewer():
            try:
                # The native reaper must distinguish this owned cleanup from
                # an unsolicited signal. No command line, keys or desktop
                # contents are recorded.
                process._remote_link_cleanup_requested = True
                process.terminate()
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
            except ProcessLookupError:
                pass
        if process is not None and process.poll() is None:
            if native_summary:
                # Transport/proxies are already closed. Give only our own
                # native viewer a bounded, disconnected summary lifetime.
                def retire():
                    try:
                        process.wait(timeout=35)
                    except subprocess.TimeoutExpired:
                        stop_viewer()
                    finally:
                        with self.proxy_lock:
                            if process in self.apps:
                                self.apps.remove(process)
                threading.Thread(target=retire, name='remote-link-viewer-summary', daemon=True).start()
            else:
                stop_viewer()
        with self.lan_lock:
            if self.lan and self.lan[0] == lease:
                self.disconnect_lan(release=False)

    def local_account(self, token):
        # Ending local control must work even when the server is offline or
        # the account has expired. Only the currently bound UI may do this.
        require(isinstance(token, str) and isinstance(self.auto_token, str) and
                hmac.compare_digest(token, self.auto_token), '请先登录本机账户', 401)

    def desktop_status(self, token, client_id):
        self.local_account(token)
        self.desktop_clients.touch(client_id)
        value = {'ok': True, 'sessions': self.p2p.run(self.p2p.desktop_sessions(), 2)}
        if hasattr(self, 'desktop_flow'):
            value['preparation'] = self.desktop_flow.status(token)
        navigation = getattr(self, 'viewer_navigation', None)
        if navigation is not None and navigation['deadline'] > time.monotonic() and \
                navigation['owner'] == hashlib.sha256(token.encode()).digest():
            value['navigation'] = {key: navigation[key] for key in ('request_id', 'action', 'device_id', 'mode', 'quality')}
        return value

    def end_desktops(self, token, direction, session_id=None):
        self.local_account(token)
        require(direction in ('incoming', 'outgoing', 'all'), '结束方向无效', 400)
        require(session_id is None or isinstance(session_id, str) and
                re.fullmatch(r'[a-f0-9]{64}', session_id), '控制会话标识无效', 400)
        if direction in ('all', 'outgoing') and session_id is None:
            self.desktop_generation += 1
        count = self.p2p.run(self.p2p.end_desktops(direction, session_id), 7)
        return {'ok': True, 'ended': count}

    def desktop_client_close(self, token, client_id):
        self.local_account(token)
        if self.desktop_clients.close(client_id):
            self.desktop_generation += 1
            self.p2p.run(self.p2p.end_desktops('outgoing'), 7)
        return {'ok': True}

    def proxy(self, grant, address=None):
        agent = self
        class Proxy(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self.request.settimeout(5)
                    with agent.p2p.open_stream(grant['lease'], address) as upstream:
                        bridge_tcp(self.request, upstream, agent.closed)
                except (OSError, ValueError, Denied):
                    pass
        class ProxyServer(socketserver.ThreadingTCPServer):
            daemon_threads = True
            def __init__(self):
                self.slots = threading.BoundedSemaphore(8)
                self.connections, self.connections_lock = set(), threading.Lock()
                super().__init__(('127.0.0.1', 0), Proxy)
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
        with self.proxy_lock:
            cache = self.lease_proxies.setdefault(grant['lease'], {})
            if address in cache:
                return cache[address].server_address[1]
            require(len(self.proxies) < 32, '本机连接数量达到上限', 429)
            server = ProxyServer()
            cache[address] = server
            self.proxies.append(server)
            threading.Thread(target=lambda: server.serve_forever(poll_interval=0.1), daemon=True).start()
        if not self.p2p.run(self.p2p.lease_open(grant['lease']), 2):
            self.link_closed(grant['lease'])
            raise Denied(409, '远程控制已经结束')
        return server.server_address[1]

    def disconnect_lan(self, release=True):
        with self.lan_lock:
            previous, self.lan = self.lan, None
            self.lan_connected_target = None
            self.lan_connected_networks = None
            try:
                self.net_request({"op": "stop"})
            except (OSError, Denied):
                # A crashed independent helper expires its own hook; closing
                # all local streams must not depend on contacting it first.
                pass
            if previous:
                previous[1].close_connections()
                previous[1].shutdown()
                previous[1].server_close()
                if release:
                    try:
                        self.rpc("release", lease=previous[0])
                    except (OSError, Denied):
                        pass
        return {"ok": True, "message": "内网已断开，专用路由规则已移除"}

    def connect_lan(self, grant, auto_session=None):
        with self.session_lock:
            if auto_session is not None:
                require(auto_session == (self.auto_token, self.auto_generation) and not self.auto_paused,
                        "账户或内网设置已变化，取消旧连接", 401)
            with self.lan_lock:
                return self._connect_lan(grant)

    def _connect_lan(self, grant):
        require(self.lan is None, "已有内网连接，请先断开", 409)
        import ipaddress
        require(not any(ipaddress.ip_network(net).overlaps(blocked) for net in grant["networks"] for blocked in self.excluded),
                "内网网段与本机控制网络重叠，拒绝接管", 400)
        agent = self
        class Proxy(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    address = self.request.getsockopt(socket.SOL_IP, 80, 16)  # SO_ORIGINAL_DST
                    port = struct.unpack("!H", address[2:4])[0]
                    host = socket.inet_ntoa(address[4:8])
                    with agent.p2p.open_stream(grant["lease"], (host, port)) as upstream:
                        bridge_tcp(self.request, upstream, agent.closed)
                except (OSError, ValueError, Denied):
                    pass
        class ProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True
            def __init__(self):
                self.slots = threading.BoundedSemaphore(32)
                self.connections, self.connections_lock = set(), threading.Lock()
                super().__init__(('127.0.0.1', 0), Proxy)
            def close_connections(self):
                with self.connections_lock:
                    connections = list(self.connections)
                for stream in connections:
                    try:
                        stream.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    stream.close()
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
        proxy = ProxyServer()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            value = {"op": "start", "port": proxy.server_address[1], "networks": grant["networks"]}
            if 'authorization' in grant:
                value['authorization'] = grant['authorization']
            self.net_request(value)
        except BaseException:
            proxy.shutdown()
            proxy.server_close()
            raise
        with self.lan_lock:
            self.lan = (grant["lease"], proxy)
            self.lan_connected_target = {'device_id': grant['device_id'], 'name': grant['name']}
            self.lan_connected_networks = list(grant['networks'])
        try:
            self.rpc("check", lease=grant["lease"])
        except BaseException:
            self.disconnect_lan()
            raise
        return {"ok": True, "message": "P2P 内网已接通：" + "、".join(grant["networks"]) + "（TCP；不会代理默认路由）"}

    def start_services(self):
        raise NotImplementedError("桌面采集和服务启动由平台实现提供")

    def connect(self, *args, **kwargs):
        raise NotImplementedError("连接窗口由原生平台实现提供")

def local_handler(agent):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass
        def reply(self, status, value):
            body = json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        def handle_api(self):
            try:
                host, origin = self.headers.get("Host"), self.headers.get("Origin")
                require(len(self.headers.get_all("Host", [])) == 1 and
                        len(self.headers.get_all("Origin", [])) <= 1 and
                        host in ("127.0.0.1:32119", "localhost:32119") and
                        (origin is None or origin == "http://" + host), "拒绝跨来源代理请求")
                if self.path == "/health" and self.command == "GET":
                    return self.reply(200, {"ok": bool(agent.identity)})
                authorization = self.headers.get("Authorization", "")
                token = authorization[7:] if authorization.startswith("Bearer ") else None
                body = {}
                if self.command == "POST":
                    require(self.headers.get("Content-Type", "").split(";")[0] == "application/json", "请使用 JSON", 415)
                    lengths = self.headers.get_all("Content-Length", [])
                    require(len(lengths) == 1 and not self.headers.get("Transfer-Encoding"), "消息长度无效", 400)
                    size = int(lengths[0])
                    require(0 <= size <= LOCAL_FRAME, "消息过大", 413)
                    self.connection.settimeout(5)
                    body = json.loads(self.rfile.read(size))
                    require(isinstance(body, dict), "JSON 格式无效", 400)
                path = self.path.removeprefix("/v1/lab/")
                if self.command == "GET" and path == "status":
                    result = agent.status(token)
                elif self.command == "POST" and path == "bind":
                    result = agent.bind(token, body.get("installation_id"))
                elif self.command == "POST" and path == "unbind":
                    result = agent.unbind()
                elif self.command == "POST" and path == "preferences":
                    result = agent.rpc("preferences", token=token,
                                       **{key: body.get(key) for key in ("code_enabled", "passwordless", "services")},
                                       exported_networks=networks(body.get("exported_networks", [])))
                elif self.command == 'POST' and path == 'device-name':
                    require(set(body) == {'name'}, '设备名称参数无效', 400)
                    result = agent.rename_device(token, body.get('name'))
                elif self.command == "POST" and path == "rotate-code":
                    if not getattr(agent, 'is_guest', lambda _t: False)(token):
                        agent.local_account(token)
                    agent.rotate()
                    result = {"ok": True}
                elif self.command == "POST" and path == "connect":
                    result = agent.connect(token, body.get("device_id"), body.get("code", ""), body.get("mode"),
                                           quality=body.get('quality', 7))
                elif self.command == 'POST' and path == 'desktop-status':
                    result = agent.desktop_status(token, body.get('client_id'))
                elif self.command == 'POST' and path == 'prepare-desktop':
                    result = agent.desktop_flow.begin(token, body.get('attempt_id'), body.get('device_id'),
                                                     body.get('code', ''), body.get('mode'), body.get('client_id'))
                elif self.command == 'POST' and path == 'cancel-desktop':
                    result = agent.desktop_flow.cancel(token, body.get('attempt_id'))
                elif self.command == 'POST' and path == 'open-desktop':
                    result = agent.desktop_flow.open(token, body.get('attempt_id'), body.get('quality', 7),
                                                     body.get('control', True), body.get('clipboard', True))
                elif self.command == 'POST' and path == 'end-desktops':
                    result = agent.end_desktops(token, body.get('direction'), body.get('session_id'))
                elif self.command == 'POST' and path == 'desktop-client-close':
                    result = agent.desktop_client_close(token, body.get('client_id'))
                elif self.command == 'GET' and path == 'advertisement-frame':
                    result = agent.advertisement.frame(token)
                elif self.command == "POST" and path == "networks":
                    agent.local_account(token)
                    agent.rpc('status', token=token)
                    result = agent.configure_networks(body.get("networks"))
                elif self.command == 'POST' and path == 'lan-target':
                    result = agent.select_lan_target(token, body.get('device_id'))
                elif self.command == "POST" and path == "disconnect-lan":
                    agent.local_account(token)  # local stop stays available if the coordinator is down
                    result = agent.pause_lan()
                elif self.command == "POST" and path == "resume-lan":
                    agent.local_account(token)
                    agent.rpc('status', token=token)
                    result = agent.resume_lan()
                elif self.command == "POST" and path == "chat-send":
                    agent.local_account(token)
                    agent.rpc("status", token=token)  # live account + service expiry
                    agent.p2p.run(agent.p2p.chat_send(body.get("chat_id"), body.get("text"), body.get("burn"), body.get("message_id")), 8)
                    result = {"ok": True}
                elif self.command == "POST" and path == "chat-read":
                    agent.local_account(token)
                    agent.rpc("status", token=token)
                    agent.p2p.run(agent.p2p.chat_read(body.get("chat_id"), body.get("id")), 8)
                    result = {"ok": True}
                else:
                    raise Denied(404, "未知代理接口")
                self.reply(200, result)
            except Denied as error:
                self.reply(error.status, {"error": error.message})
            except (asyncio.TimeoutError, TimeoutError):
                # Python 3.10's asyncio.TimeoutError is NOT an OSError. Always
                # finish the HTTP response instead of dropping the UI request.
                self.reply(504, {"error": "加密连接超时，请确认对方在线并检查双方网络"})
            except (OSError, ValueError, KeyError, TypeError):
                self.reply(502, {"error": "设备连接服务暂不可用，请稍后重试"})
        do_GET = do_POST = handle_api
    return Handler
