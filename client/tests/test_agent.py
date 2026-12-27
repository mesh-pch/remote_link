import socket
import asyncio
import unittest
from unittest.mock import Mock, patch
from agent import RealAgent
from remote import Denied


class AgentTests(unittest.TestCase):
    def test_native_shutdown_requires_exact_installation_and_no_other_native_window(self):
        import json, tempfile, threading, os
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            agent=self.agent()
            agent.fixture=Path(directory)/'client'
            folder=agent.fixture/'desktop';folder.mkdir(parents=True)
            record=folder/'desktop.json'
            installation='desktop-'+'a'*32
            record.write_text(json.dumps({'installation_id':installation}));record.chmod(0o600)
            agent.stop_requested=threading.Event()
            agent.desktop_clients=Mock();agent.desktop_clients.available.return_value=False
            request={'op':'shutdown-native','installation_id':installation}
            with patch('agent.verify_native_peer') as verify, patch('agent.threading.Timer') as timer:
                self.assertEqual(agent.shutdown_native(request,1234,os.getuid()),{'ok':True,'stopping':True})
                verify.assert_called_once_with(Path(directory)/'bin/remote-link-desktop',1234,os.getuid())
                timer.assert_called_once_with(.15,agent.stop_requested.set)
                self.assertFalse(agent.stop_requested.is_set())
                agent.desktop_clients.available.return_value=True
                with self.assertRaises(Denied):agent.shutdown_native(request,1234,os.getuid())
                self.assertEqual(timer.call_count,1)
                agent.desktop_clients.available.return_value=False
                for value in (dict(request,installation_id='desktop-'+'b'*32),dict(request,extra=True)):
                    with self.assertRaises(Denied):agent.shutdown_native(value,1234,os.getuid())
                self.assertEqual(timer.call_count,1)

    def test_unverified_process_cannot_request_native_shutdown(self):
        agent=self.agent()
        agent.fixture=agent.state.parent
        with patch('agent.verify_native_peer',side_effect=Denied(403,'untrusted')),patch('agent.threading.Timer') as timer:
            with self.assertRaises(Denied):agent.shutdown_native({'op':'shutdown-native','installation_id':'desktop-'+'a'*32},1234,99999)
            timer.assert_not_called()

    def agent(self):
        import threading
        agent = RealAgent.__new__(RealAgent)
        agent.registration_needed = threading.Event()
        agent.registration_next = agent.registration_failures = agent.registration_recoveries = 0
        agent.registration_stage, agent.registration_last_error = 'ready', None
        agent.lan = None
        agent.transport = Mock()
        agent.excluded = []
        agent.service_ports = {'desktop': 32126, 'desktop-view': 32127, 'ssh': 32125, 'web': 32124}
        from pathlib import Path
        agent.state = Path('/private-test-state')
        agent.capture = Mock()
        agent.capture_children = []
        agent.capture.available.return_value = True
        agent.auto_token = 'unit-memory-token'
        agent.guest_token = 'guest-' + 'e' * 64
        return agent

    def auto_agent(self):
        import threading
        from types import SimpleNamespace
        import stat
        import os
        agent = self.agent()
        agent.session_lock = threading.RLock()
        agent.auto_generation, agent.auto_next = 1, 0
        agent.auto_paused, agent.auto_busy = False, False
        agent.helper_path = Mock(return_value=Mock())
        agent.helper_path.return_value.lstat.return_value = SimpleNamespace(
            st_mode=stat.S_IFSOCK | 0o600, st_uid=os.getuid())
        agent.net_request = Mock(return_value={'ok': True, 'active': False})
        return agent

    def test_stale_helper_does_not_start_remote_connection_or_change_preference(self):
        agent = self.auto_agent()
        agent.net_request.side_effect = ConnectionRefusedError()
        with patch('remote.Agent.auto_tick') as remote_tick:
            agent.auto_tick()
            remote_tick.assert_not_called()
            agent.net_request.assert_called_once_with({'op': 'status'})
            self.assertEqual(agent.auto_state, 'helper_required')
            self.assertGreater(agent.auto_next, 0)
            agent.auto_tick()  # bounded local retry, not a busy loop
            self.assertEqual(agent.net_request.call_count, 1)

    def test_ready_helper_is_checked_before_remote_policy_runs(self):
        agent = self.auto_agent()
        with patch('remote.Agent.auto_tick') as remote_tick:
            agent.auto_tick()
            remote_tick.assert_called_once_with()
        agent.net_request.assert_called_once_with({'op': 'status'})

    def test_paused_or_live_lan_does_not_probe_helper_or_interrupt_streams(self):
        for state in ('paused', 'busy', 'connected', 'logged-out'):
            agent = self.auto_agent()
            if state == 'paused':
                agent.auto_paused = True
            elif state == 'busy':
                agent.auto_busy = True
            elif state == 'connected':
                agent.lan = ('existing-unit-lease',)
            else:
                agent.auto_token = None
            with patch('remote.Agent.auto_tick') as remote_tick:
                agent.auto_tick()
                remote_tick.assert_not_called()
                agent.net_request.assert_not_called()

    def test_external_lan_uses_bound_transport(self):
        agent = self.agent()
        agent.service_socket('192.168.10.55', 8091)
        agent.transport.socket.assert_called_once_with('tcp', ('192.168.10.55', 8091))

    def test_lan_cannot_target_public_or_virtual_ranges(self):
        import ipaddress
        agent = self.agent()
        agent.excluded = [ipaddress.ip_network('10.251.1.0/24')]
        for host in ['8.8.8.8', '10.251.1.1', '169.254.169.254']:
            with self.assertRaises(ValueError):
                agent.service_socket(host, 443)
        agent.transport.socket.assert_not_called()

    def test_desktop_is_owner_unix_socket_not_exposed_tcp(self):
        agent, stream = self.agent(), Mock()
        with patch('agent.socket.socket', return_value=stream) as create:
            self.assertIs(agent.service_socket('127.0.0.1', 32126), stream)
        create.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
        stream.connect.assert_called_once_with('/private-test-state/desktop.sock')
        agent.transport.socket.assert_not_called()

    def test_fixed_service_boundary_and_no_fake_lan_success(self):
        agent = self.agent()
        with self.assertRaises(Denied):
            agent.service_socket('127.0.0.1', 22)
        helper = Mock()
        helper.is_socket.return_value = False
        with patch.object(agent, 'helper_path', return_value=helper), self.assertRaises(Denied) as error:
            agent.connect_lan({'lease': 'unit'})
        self.assertEqual(error.exception.status, 501)

    def test_native_startup_health_is_local_and_does_not_expose_credentials(self):
        from types import SimpleNamespace
        agent = self.agent()
        agent.identity, agent.interface = '123456789', {'name': 'physical-unit'}
        import threading
        agent.device_credentials = SimpleNamespace(token='secret-unit-token', clock=lambda: 100, expires=101,
                                                    lock=threading.RLock())
        agent.p2p = SimpleNamespace(links={'unit-lease': object()})
        result = agent.diagnostic({'op': 'health'})
        self.assertTrue(result['credential_valid'])
        self.assertEqual(result['active_connections'], 1)
        self.assertNotIn('token', result)
        self.assertNotIn('credential', result)
        self.assertEqual(result['device_registration']['stage'], 'ready')
        self.assertNotIn('secret-unit-token', str(result))
        agent.device_credentials.expires = 100
        self.assertFalse(agent.diagnostic({'op': 'health'})['credential_valid'])

    def test_unavailable_capture_returns_retryable_error_before_opening_a_socket(self):
        agent = self.agent()
        agent.capture.available.return_value = False
        with patch('agent.socket.socket') as create:
            with self.assertRaises(Denied) as failure:
                agent.service_socket('127.0.0.1', 32126)
        self.assertEqual(failure.exception.status, 503)
        create.assert_not_called()

    def test_native_capture_is_loaded_from_the_installation_not_frozen_source_location(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory)
            capture = bundle / 'bin/remote-link-capture'
            capture.parent.mkdir()
            capture.write_bytes(b'synthetic-not-executed')
            capture.chmod(0o700)
            agent = self.agent()
            agent.fixture = bundle / 'client'
            agent.state = agent.fixture / 'state'
            agent.configuration = {'tools': 'tools', 'display': ':999', 'xauthority': '/synthetic-only'}
            agent.start_child = Mock()
            agent.start_capture()
            self.assertEqual(agent.start_child.call_args.args[0], [str(capture), str(agent.state / 'desktop.sock'),
                str(agent.state / 'view.sock')])
            self.assertTrue(agent.start_child.call_args.kwargs['capture'])
            self.assertFalse(agent.start_child.call_args.kwargs['critical'])

    def test_stale_configured_display_recovers_to_live_local_session_only(self):
        from pathlib import Path
        import agent as agent_mod
        with patch.object(agent_mod, '_local_display_socket', side_effect=lambda d, **_k: Path('/tmp/.X11-unix/X0') if d == ':0' else None), \
                patch.object(agent_mod, '_safe_xauthority', side_effect=lambda p: p if p == '/run/user/1000/gdm/Xauthority' else None), \
                patch.object(agent_mod, '_systemd_user_x11_env', return_value={'DISPLAY': ':0', 'XAUTHORITY': '/run/user/1000/gdm/Xauthority'}), \
                patch.object(agent_mod, '_unique_owned_x11_display', return_value=None):
            # Configured :1 is stale; live env :0 wins safely.
            self.assertEqual(
                agent_mod.resolve_x11_environment(
                    {'display': ':1', 'xauthority': '/run/user/1000/gdm/Xauthority'},
                    {'DISPLAY': ':0'},
                ),
                (':0', '/run/user/1000/gdm/Xauthority'),
            )
            # Even when agent process has no DISPLAY env, systemd user env :0 recovers.
            self.assertEqual(
                agent_mod.resolve_x11_environment(
                    {'display': ':1', 'xauthority': '/stale-auth'},
                    {},
                ),
                (':0', '/run/user/1000/gdm/Xauthority'),
            )
            # Remote TCP DISPLAY values are never accepted.
            self.assertIsNone(agent_mod._local_display_socket('192.168.1.5:0'))

    def test_net_helper_pkexec_failure_surfaces_bounded_user_error_not_silent_success(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory)
            agent_bin = bundle / 'bin/remote-link-agent/remote-link-agent'
            agent_bin.parent.mkdir(parents=True)
            agent_bin.write_bytes(b'synthetic')
            agent_bin.chmod(0o700)
            agent = self.agent()
            agent.fixture = bundle / 'client'
            agent.configuration = {'display': ':0', 'xauthority': '/synthetic-only'}
            agent._helper_running = Mock(return_value=False)

            stale = Mock(returncode=1, stdout='', stderr='ValueError: 已有内网助手属于其他设备或授权服务器，拒绝覆盖身份\n/secret/path')
            with patch('agent.Path.is_file', return_value=True), \
                    patch('agent.subprocess.run', return_value=stale):
                with self.assertRaises(Denied) as ctx:
                    agent.ensure_helper_installed()
            self.assertEqual(ctx.exception.status, 409)
            self.assertIn('旧安装残留的内网助手', ctx.exception.message)
            self.assertNotIn('/secret/path', ctx.exception.message)

            cancelled = Mock(returncode=126, stdout='', stderr='Error executing command as another user: Not authorized')
            with patch('agent.Path.is_file', return_value=True), \
                    patch('agent.subprocess.run', return_value=cancelled):
                with self.assertRaises(Denied) as ctx:
                    agent.ensure_helper_installed()
            self.assertEqual(ctx.exception.status, 403)
            self.assertIn('未完成系统密码授权', ctx.exception.message)

    def test_capture_failure_ends_only_incoming_desktop_and_preserves_account(self):
        agent = self.agent()
        agent.auto_token, agent.lan = 'unit-memory-token', ('unit-lan',)
        agent.p2p, agent.apps = Mock(), []
        process = Mock()
        process.poll.return_value = -11
        agent.capture_children.append(process)
        with patch('builtins.print'):
            agent.capture_failed(process, -11)
        agent.p2p.end_desktops.assert_called_once_with('incoming')
        agent.p2p.close_all.assert_not_called()
        self.assertEqual(agent.auto_token, 'unit-memory-token')
        self.assertEqual(agent.lan, ('unit-lan',))
        self.assertEqual(agent.apps, [])
        self.assertEqual(agent.capture_children, [])

    def test_capture_sockets_fit_when_control_ipc_is_at_unix_path_limit(self):
        import os, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory)
            capture = bundle / 'bin/remote-link-capture'
            capture.parent.mkdir()
            capture.write_bytes(b'synthetic-not-executed')
            capture.chmod(0o700)
            # 94-byte parent + slash + 12-byte control.sock = 107 bytes.
            state = bundle / ('s' * (94 - len(os.fsencode(bundle)) - 1))
            state.mkdir(mode=0o700)
            self.assertEqual(len(os.fsencode(state / 'control.sock')), 107)
            self.assertGreater(len(os.fsencode(state / 'desktop-view.sock')), 107)
            agent = self.agent()
            agent.fixture, agent.state = bundle / 'client', state
            agent.configuration = {'tools': 'tools', 'display': ':999', 'xauthority': '/synthetic-only'}
            agent.start_child = Mock()
            agent.start_capture()
            paths = agent.start_child.call_args.args[0][1:]
            self.assertEqual(paths, [str(state / 'desktop.sock'), str(state / 'view.sock')])
            for path in paths:
                self.assertLessEqual(len(os.fsencode(path)), 107)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                    stream.bind(path)
                    os.chmod(path, 0o600)
            self.assertTrue(agent.capture_socket_ready())
            # Connecting readonly must use the same short path and stay isolated.
            stream = Mock()
            with patch('agent.socket.socket', return_value=stream):
                agent.service_socket('127.0.0.1', 32127)
            stream.connect.assert_called_once_with(str(state / 'view.sock'))

    def test_p2p_timeout_is_explicit_and_releases_the_grant(self):
        agent = self.agent()
        agent.desktop_generation = 0
        agent.rpc = Mock(return_value={'lease': 'unit-lease'})
        agent.p2p = Mock()
        agent.p2p.run.side_effect = asyncio.TimeoutError()
        with self.assertRaises(Denied) as failure:
            agent.establish('unit-memory-token', '123456789', '', 'desktop')
        self.assertEqual(failure.exception.status, 504)
        self.assertIn('加密连接', failure.exception.message)
        self.assertNotIn('P2P', failure.exception.message)
        self.assertNotIn('证书', failure.exception.message)
        self.assertEqual(agent.rpc.call_args.args, ('release',))
        self.assertEqual(agent.rpc.call_args.kwargs, {'lease': 'unit-lease'})

    def test_native_viewer_command_has_no_credential_and_rejects_invalid_target(self):
        from pathlib import Path
        from agent import native_viewer_command
        command = native_viewer_command(Path('/private/bin/remote-link-desktop'),
                                        Path('/private/runtime/stream'), '123456789')
        self.assertEqual(command, ['/private/bin/remote-link-desktop', '--viewer-socket',
                                   '/private/runtime/stream', '--peer-id', '123456789'])
        for target in ('123 456 789', '１２３４５６７８９', '123456789;exit', None):
            with self.assertRaises(Denied):
                native_viewer_command(Path('/private/binary'), Path('/private/stream'), target)
        self.assertEqual(native_viewer_command(Path('/private/binary'), Path('/private/stream'),
            '123456789', read_only=True)[-1], '--viewer-read-only')

    def test_read_only_grant_uses_a_separate_capture_socket_and_cannot_select_control(self):
        from pathlib import Path
        from agent import native_viewer_command
        agent = self.agent()
        stream = Mock()
        with patch('agent.socket.socket', return_value=stream):
            self.assertIs(agent.service_socket('127.0.0.1', 32127), stream)
        stream.connect.assert_called_once_with('/private-test-state/view.sock')
        with self.assertRaises(Denied):
            native_viewer_command(Path('/private/binary'), Path('/private/stream'), '123456789', read_only=1)

    def test_reconnect_is_owner_bound_navigation_not_automatic_remote_access(self):
        import hashlib
        import os
        import threading
        from pathlib import Path
        from types import SimpleNamespace
        agent = self.agent()
        agent.fixture = Path('/private/bundle/client')
        agent.proxy_lock = threading.RLock()
        owner = hashlib.sha256(agent.auto_token.encode()).digest()
        process = SimpleNamespace(pid=1234, _remote_link_native_viewer=True,
            _remote_link_device_id='123456789', _remote_link_mode='desktop-view',
            _remote_link_quality=4, _remote_link_ui_owner=owner, poll=lambda: None)
        agent.apps = [process]
        agent.establish = Mock()
        with patch('agent.verify_native_peer') as verify:
            self.assertEqual(agent.viewer_action({'op': 'viewer-action', 'action': 'reconnect'},
                1234, os.getuid()), {'ok': True})
            verify.assert_called_once_with(Path('/private/bundle/bin/remote-link-desktop'), 1234, os.getuid())
        navigation = agent.viewer_navigation
        self.assertEqual(navigation['action'], 'reconnect')
        self.assertEqual(navigation['device_id'], '123456789')
        self.assertEqual(navigation['mode'], 'desktop-view')
        self.assertEqual(navigation['owner'], owner)
        self.assertNotIn(agent.auto_token, str(navigation))
        self.assertNotIn('code', navigation)
        agent.establish.assert_not_called()
        with patch('agent.verify_native_peer'):
            for values, pid in [({'op': 'viewer-action', 'action': 'reconnect'}, 5678),
                ({'op': 'viewer-action', 'action': 'reconnect', 'device_id': '999999999'}, 1234),
                ({'op': 'viewer-action', 'action': 'connect'}, 1234)]:
                with self.assertRaises(Denied):
                    agent.viewer_action(values, pid, os.getuid())
        self.assertIs(agent.viewer_navigation, navigation)

    def test_return_workspace_uses_verified_viewer_owner_without_opening_a_connection(self):
        import hashlib
        import os
        import threading
        from pathlib import Path
        from types import SimpleNamespace
        agent = self.agent()
        agent.fixture = Path('/private/bundle/client')
        agent.proxy_lock = threading.RLock()
        owner = hashlib.sha256(agent.auto_token.encode()).digest()
        agent.apps = [SimpleNamespace(pid=1234, _remote_link_native_viewer=True,
            _remote_link_device_id='123456789', _remote_link_mode='desktop',
            _remote_link_quality=7, _remote_link_ui_owner=owner, poll=lambda: None)]
        agent.establish = Mock()
        agent.open_prepared_desktop = Mock()
        with patch('agent.verify_native_peer') as verify:
            self.assertEqual(agent.viewer_action({'op': 'viewer-action', 'action': 'workspace'},
                1234, os.getuid()), {'ok': True})
            verify.assert_called_once_with(Path('/private/bundle/bin/remote-link-desktop'), 1234, os.getuid())
        self.assertEqual(agent.viewer_navigation['action'], 'workspace')
        self.assertEqual(agent.viewer_navigation['owner'], owner)
        agent.establish.assert_not_called()
        agent.open_prepared_desktop.assert_not_called()

    def test_failed_native_accept_thread_leaves_no_socket_or_cached_shutdown(self):
        import tempfile
        import threading
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            runtime.chmod(0o700)
            agent = self.agent()
            agent.fixture = runtime / 'bundle/client'
            agent.proxy_lock = threading.RLock()
            agent.lease_proxies, agent.proxies = {}, []
            agent.p2p = Mock()
            with patch.dict('os.environ', {'XDG_RUNTIME_DIR': directory}), \
                    patch('agent.threading.Thread.start', side_effect=RuntimeError('unit thread error')):
                with self.assertRaises(RuntimeError):
                    agent.native_viewer_proxy({'lease': 'unit-lease'})
            self.assertEqual(list(runtime.iterdir()), [])
            self.assertEqual(agent.lease_proxies, {})
            self.assertEqual(agent.proxies, [])
            agent.p2p.open_stream.assert_not_called()

    def test_private_viewer_rejects_an_unrelated_local_executable_before_p2p_stream(self):
        import tempfile
        import threading
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            runtime.chmod(0o700)
            agent = self.agent()
            agent.fixture = runtime / 'bundle/client'
            agent.closed = threading.Event()
            agent.proxy_lock = threading.RLock()
            agent.lease_proxies, agent.proxies = {}, []
            agent.p2p = Mock()
            agent.p2p.run.return_value = True
            with patch.dict('os.environ', {'XDG_RUNTIME_DIR': directory}), \
                    patch('agent.verify_native_peer', side_effect=Denied(403, 'unit untrusted process')) as verify:
                path = agent.native_viewer_proxy({'lease': 'unit-lease'})
                server = agent.proxies[0]
                try:
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                        stream.settimeout(2)
                        stream.connect(str(path))
                        self.assertEqual(stream.recv(1), b'')
                    verify.assert_called_once()
                    agent.p2p.open_stream.assert_not_called()
                finally:
                    server.shutdown()
                    server.server_close()
                self.assertFalse(path.exists())
                self.assertFalse(path.parent.exists())


if __name__ == '__main__':
    unittest.main()
