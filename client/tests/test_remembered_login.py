"""Device-bound restart state; no live network, listeners or real accounts."""
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from remembered_login import RememberedLogin

INSTALL = 'desktop-' + '1' * 32


class RememberedLoginTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.agent = SimpleNamespace(state=Path(self.temporary.name), account_lock=threading.RLock(),
            device=SimpleNamespace(public='b' * 64), auto_token='a' * 64,
            transport=SimpleNamespace(server_ip='192.0.2.1', request=Mock()), bind=Mock())
        self.recovery = RememberedLogin(self.agent)
        self.recovery.prepare(INSTALL)

    def reply(self, value):
        self.agent.transport.request.return_value = (200, value, 'fixture-tls')

    def test_file_contains_only_reference_not_password_or_account_bearer(self):
        value = json.loads(self.recovery.path.read_text())
        self.assertEqual(self.recovery.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(value), {'version', 'reference', 'installation_id', 'device_key', 'server_ip', 'action'})
        self.assertNotIn(self.agent.auto_token, self.recovery.path.read_text())
        self.assertEqual(len(value['reference']), 64)
        self.reply({'status': 'remembered'})
        self.recovery.tick()
        self.assertEqual(self.recovery.state, 'ready')
        args = self.agent.transport.request.call_args.args
        self.assertEqual(args[:2], ('POST', '/v1/auth/device/remember'))
        self.assertEqual(set(args[2]), {'reference', 'installation_id'})

    def test_new_process_resumes_using_original_device_binding(self):
        self.agent.auto_token = None
        restored = RememberedLogin(self.agent)
        self.reply({'status': 'resumed', 'session': {'token': 'c' * 64,
            'expires_at': int(time.time()) + 3600, 'account': {'id': 7, 'enabled': True}}})
        restored.tick()
        self.agent.bind.assert_called_once_with('c' * 64, INSTALL, remember=False)
        self.assertEqual(restored.state, 'ready')
        restored.tick()
        self.assertEqual(self.agent.transport.request.call_count, 1)

    def test_offline_logout_survives_restart_and_never_resumes(self):
        self.recovery.forget()
        self.agent.auto_token = None
        restored = RememberedLogin(self.agent)
        self.agent.transport.request.side_effect = OSError('offline')
        restored.tick()
        self.assertEqual(restored.state, 'signed_out')
        self.assertEqual(self.agent.transport.request.call_args.args[1], '/v1/auth/device/forget')
        self.agent.bind.assert_not_called()
        self.agent.transport.request.side_effect = None
        self.reply({'status': 'forgotten'})
        restored.next_attempt = 0
        restored.tick()
        self.assertFalse(restored.path.exists())
        self.assertIsNone(RememberedLogin(self.agent).record)

    def test_network_retry_bounded_and_active_login_never_rebound(self):
        self.agent.transport.request.side_effect = OSError('offline')
        with patch('remembered_login.time.monotonic', return_value=100):
            self.recovery.tick()
            self.assertEqual(self.recovery.next_attempt, 130)
            self.recovery.tick()
            self.assertEqual(self.agent.transport.request.call_count, 1)
            self.recovery.failures = 100
            self.recovery.next_attempt = 0
            self.recovery.tick()
            self.assertEqual(self.recovery.next_attempt, 400)
        self.agent.bind.assert_not_called()
        self.assertEqual(self.agent.auto_token, 'a' * 64)

    def test_expired_access_does_not_wait_for_four_hour_grant_refresh(self):
        self.reply({'status': 'remembered'})
        self.recovery.tick()
        self.assertGreater(self.recovery.next_attempt, time.monotonic() + 3600)
        self.agent.auto_token = None
        self.recovery.schedule_resume()
        self.reply({'status': 'resumed', 'session': {'token': 'c' * 64,
            'expires_at': int(time.time()) + 3600, 'account': {'id': 7, 'enabled': True}}})
        self.recovery.tick()
        self.agent.bind.assert_called_once_with('c' * 64, INSTALL, remember=False)
        self.assertEqual(self.recovery.state, 'ready')

    def test_rescheduling_never_changes_an_offline_logout_into_resume(self):
        self.recovery.forget()
        self.agent.auto_token = None
        self.recovery.schedule_resume()
        self.reply({'status': 'forgotten'})
        self.recovery.tick()
        self.assertEqual(self.agent.transport.request.call_args.args[1], '/v1/auth/device/forget')
        self.agent.bind.assert_not_called()

    def test_revocation_clears_file_and_bad_session_never_installed(self):
        self.agent.auto_token = None
        for session in ({'token': 'c' * 64, 'expires_at': 1, 'account': {'enabled': True}},
                        {'token': 'c' * 64, 'expires_at': True, 'account': {'enabled': True}},
                        {'token': 'c' * 64, 'expires_at': int(time.time()) + 100, 'account': {'enabled': False}}):
            self.reply({'status': 'resumed', 'session': session})
            self.recovery.next_attempt = 0
            self.recovery.tick()
            self.agent.bind.assert_not_called()
        self.reply({'status': 'invalid'})
        self.recovery.next_attempt = 0
        self.recovery.tick()
        self.assertEqual(self.recovery.state, 'login_required')
        self.assertFalse(self.recovery.path.exists())

    def test_device_limit_keeps_grant_but_not_access(self):
        self.agent.auto_token = None
        self.reply({'status': 'device_limit'})
        self.recovery.tick()
        self.assertEqual(self.recovery.state, 'device_limit')
        self.assertTrue(self.recovery.path.exists())
        self.agent.bind.assert_not_called()

    def test_unsafe_or_copied_state_rejected_without_network(self):
        original = self.recovery.path.read_text()
        for field, value in (('device_key', 'd' * 64), ('server_ip', '192.0.2.2'),
                             ('installation_id', '../invalid'), ('version', True), ('token', 'secret')):
            record = json.loads(original)
            record[field] = value
            self.recovery.path.write_text(json.dumps(record))
            restored = RememberedLogin(self.agent)
            self.assertEqual(restored.state, 'invalid_local_record')
            restored.tick()
        self.recovery.path.write_text(original)
        self.recovery.path.chmod(0o644)
        self.assertEqual(RememberedLogin(self.agent).state, 'invalid_local_record')
        self.recovery.path.unlink()
        self.recovery.path.symlink_to('/dev/null')
        self.assertEqual(RememberedLogin(self.agent).state, 'invalid_local_record')
        self.agent.transport.request.assert_not_called()

    def test_full_disk_logout_falls_back_to_durable_removal(self):
        with patch.object(self.recovery, 'save', side_effect=OSError('full')):
            self.recovery.forget()
        self.assertFalse(self.recovery.path.exists())
        self.assertIsNone(self.recovery.record)
        self.assertEqual(self.recovery.state, 'signed_out')


if __name__ == '__main__':
    unittest.main()
