"""Cold-start failure tests; no network, credentials or real service restart."""
import errno
import json
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from types import MethodType, SimpleNamespace
from unittest.mock import Mock, patch

from startup import Startup, diagnostic, retryable
from wire import Denied


class StartupTests(unittest.TestCase):
    def startup_agent(self, state):
        return SimpleNamespace(
            state=state, identity='123456789', device=SimpleNamespace(public='a' * 64),
            device_credentials=SimpleNamespace(clock=lambda: 1.0, expires=100.0),
            registration_needed=threading.Event(), closed=threading.Event(), p2p=None,
            proxies=[], apps=[], children=[], capture_children=[], log_files=[],
            register_current_device=Mock(), rotate=Mock(), start_services=Mock(), recovery=Mock())

    def test_local_api_port_conflict_closes_unstarted_servers_without_shutdown(self):
        from agent import run
        for occupied_port in (32119, 32116):
            with self.subTest(port=occupied_port), tempfile.TemporaryDirectory() as directory:
                instance = self.startup_agent(Path(directory))
                control, remote_api = Mock(), Mock()
                for server in (control, remote_api):
                    # BaseServer.shutdown waits indefinitely if serve_forever
                    # never ran. Fail immediately instead of hanging the test.
                    server.shutdown.side_effect = AssertionError('shutdown before serving')
                conflict = OSError(errno.EADDRINUSE, 'private endpoint')
                construction = ([conflict] if occupied_port == 32119 else [remote_api, conflict])
                startup = Startup(Mock())
                with patch('agent.load', return_value={}), patch('agent.signal.signal'), \
                        patch('agent.PhysicalTransport'), patch('agent.RealAgent', return_value=instance), \
                        patch('agent.Engine'), patch('agent.Control', return_value=control), \
                        patch('agent.http.server.ThreadingHTTPServer', side_effect=construction), \
                        patch('agent.threading.Thread') as thread, \
                        self.assertRaises(OSError) as failure:
                    run('/synthetic/config.json', startup)
                self.assertIs(failure.exception, conflict)
                self.assertEqual(startup.stage, 'local_api')
                self.assertEqual(diagnostic(failure.exception, startup.stage)['errno'], errno.EADDRINUSE)
                self.assertFalse(retryable(failure.exception))
                control.shutdown.assert_not_called()
                control.server_close.assert_called_once()
                remote_api.shutdown.assert_not_called()
                self.assertEqual(remote_api.server_close.call_count, int(occupied_port == 32116))
                thread.assert_not_called()
                instance.p2p.close.assert_called_once()

    def test_partial_api_thread_start_only_shuts_down_started_server(self):
        from agent import run
        with tempfile.TemporaryDirectory() as directory:
            instance = self.startup_agent(Path(directory))
            control, remote_api, account_api = Mock(), Mock(), Mock()
            first_thread, second_thread = Mock(), Mock()
            failure = RuntimeError('synthetic thread startup failure')
            second_thread.start.side_effect = failure
            for server in (remote_api, account_api):
                server.shutdown.side_effect = AssertionError('shutdown before serving')
            with patch('agent.load', return_value={}), patch('agent.signal.signal'), \
                    patch('agent.PhysicalTransport'), patch('agent.RealAgent', return_value=instance), \
                    patch('agent.Engine'), patch('agent.Control', return_value=control), \
                    patch('agent.http.server.ThreadingHTTPServer', side_effect=[remote_api, account_api]), \
                    patch('agent.threading.Thread', side_effect=[first_thread, second_thread]), \
                    self.assertRaises(RuntimeError) as error:
                run('/synthetic/config.json', Startup(Mock()))
            self.assertIs(error.exception, failure)
            control.shutdown.assert_called_once()
            remote_api.shutdown.assert_not_called()
            account_api.shutdown.assert_not_called()
            for server in (control, remote_api, account_api):
                server.server_close.assert_called_once()

    def test_local_site_thread_start_failure_closes_without_shutdown(self):
        from agent import RealAgent, run
        with tempfile.TemporaryDirectory() as directory:
            instance = self.startup_agent(Path(directory))
            instance.fixture = Path(directory)
            instance.configuration = {'tools': 'tools'}
            instance.start_child = Mock()
            instance.start_services = MethodType(RealAgent.start_services, instance)
            site, thread = Mock(), Mock()
            site.shutdown.side_effect = AssertionError('shutdown before serving')
            failure = RuntimeError('synthetic thread startup failure')
            thread.start.side_effect = failure
            startup = Startup(Mock())
            with patch('agent.load', return_value={}), patch('agent.signal.signal'), \
                    patch('agent.PhysicalTransport'), patch('agent.RealAgent', return_value=instance), \
                    patch('agent.subprocess.run'), patch('agent.Engine') as engine, \
                    patch('agent.http.server.ThreadingHTTPServer', return_value=site), \
                    patch('agent.threading.Thread', return_value=thread), \
                    self.assertRaises(RuntimeError) as error:
                run('/synthetic/config.json', startup)
            self.assertIs(error.exception, failure)
            self.assertEqual(startup.stage, 'local_services')
            engine.assert_not_called()
            site.shutdown.assert_not_called()
            site.server_close.assert_called_once()

    def test_started_local_site_is_stopped_after_later_initialization_failure(self):
        from agent import run
        with tempfile.TemporaryDirectory() as directory:
            instance = self.startup_agent(Path(directory))
            instance.site, instance.site_started = Mock(), True
            failure = RuntimeError('synthetic engine startup failure')
            with patch('agent.load', return_value={}), patch('agent.signal.signal'), \
                    patch('agent.PhysicalTransport'), patch('agent.RealAgent', return_value=instance), \
                    patch('agent.Engine', side_effect=failure), \
                    self.assertRaises(RuntimeError) as error:
                run('/synthetic/config.json', Startup(Mock()))
            self.assertIs(error.exception, failure)
            instance.site.shutdown.assert_called_once()
            instance.site.server_close.assert_called_once()

    def test_transient_handshake_failure_retries_same_operation_then_recovers(self):
        emit, stopped = Mock(), Mock()
        stopped.is_set.return_value = False
        stopped.wait.return_value = False
        operation = Mock(side_effect=[ssl.SSLEOFError(8, "sensitive"), TimeoutError("sensitive"), None])
        startup = Startup(emit)
        self.assertTrue(startup.network("device_registration", operation, stopped))
        self.assertEqual(operation.call_count, 3)
        self.assertEqual([c.args[0] for c in stopped.wait.call_args_list], [5, 10])
        self.assertNotIn("sensitive", str(emit.call_args_list))

    def test_shutdown_during_backoff_does_not_retry(self):
        stopped = Mock()
        stopped.is_set.return_value = False
        stopped.wait.return_value = True
        operation = Mock(side_effect=ConnectionResetError("private"))
        self.assertFalse(Startup(Mock()).network("device_registration", operation, stopped))
        operation.assert_called_once()

    def test_boot_waits_for_physical_network_without_constructing_agent_or_touching_identity(self):
        from agent import run
        from unittest.mock import patch
        stopped = Mock()
        stopped.is_set.return_value = False
        stopped.wait.return_value = True
        with patch('agent.load', return_value={'server_ip': '192.0.2.1'}), \
                patch('agent.threading.Event', return_value=stopped), \
                patch('agent.signal.signal'), \
                patch('agent.PhysicalTransport', side_effect=OSError(errno.ENETUNREACH, 'offline')) as transport, \
                patch('agent.RealAgent') as agent:
            run('/synthetic/config.json', Startup(Mock()))
        transport.assert_called_once()
        agent.assert_not_called()
        stopped.wait.assert_called_once_with(5)

    def test_no_physical_route_is_retryable_but_unsafe_permissions_are_not(self):
        import subprocess
        from config import interface
        from unittest.mock import patch
        with patch('config.subprocess.check_output', side_effect=[
                '[]', '[]', subprocess.CalledProcessError(2, 'ip')]):
            with self.assertRaises(OSError) as error:
                interface('192.0.2.1')
        self.assertTrue(retryable(error.exception))
        self.assertFalse(retryable(OSError('unsafe socket permissions')))

    def test_both_supported_supervisor_entry_points_preserve_terminal_exit(self):
        from pathlib import Path
        client = Path(__file__).resolve().parents[1]
        for relative in ('desktop/src/bootstrap.rs', 'scripts/bundle-control.sh'):
            self.assertIn('RestartPreventExitStatus=78', (client / relative).read_text())

    def test_certificate_authentication_configuration_failures_are_terminal(self):
        for error in (
            ssl.SSLCertVerificationError(1, "private certificate"),
            PermissionError(errno.EACCES, "private path"),
            FileNotFoundError(errno.ENOENT, "private path"),
            Denied(401, "private credential"),
            Denied(403, "private account"),
            Denied(409, "changed identity"),
        ):
            stopped = Mock()
            stopped.is_set.return_value = False
            operation = Mock(side_effect=error)
            with self.assertRaises(type(error)):
                Startup(Mock()).network("device_registration", operation, stopped)
            stopped.wait.assert_not_called()
            operation.assert_called_once()

    def test_retry_delay_is_bounded_and_only_transport_or_retryable_status_recovers(self):
        stopped = Mock()
        stopped.is_set.return_value = False
        stopped.wait.side_effect = [False] * 8 + [True]
        operation = Mock(side_effect=Denied(503, "private"))
        self.assertFalse(Startup(Mock()).network("device_registration", operation, stopped))
        delays = [c.args[0] for c in stopped.wait.call_args_list]
        self.assertEqual(delays, [5, 10, 20, 40, 60, 60, 60, 60, 60])
        self.assertTrue(retryable(Denied(429, "quota")))
        self.assertFalse(retryable(ValueError("bad")))

    def test_diagnostics_whitelist_and_stage_do_not_expose_raw_exception(self):
        error = Denied(401, "synthetic-password-token-private-key")
        value = diagnostic(error, "device_registration")
        self.assertEqual(value, {
            "stage": "device_registration", "kind": "server_denied", "status": 401, "errno": None
        })
        self.assertNotIn("synthetic", json.dumps(value))
        self.assertEqual(diagnostic(ValueError("private"), "private-stage")["stage"], "unknown")
        with self.assertRaises(ValueError):
            Startup(Mock()).at("private")


if __name__ == "__main__":
    unittest.main()
