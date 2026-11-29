import json
import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import RealAgent, verify_native_peer
from remote import Denied


class SessionResumeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.agent = RealAgent.__new__(RealAgent)
        self.agent.fixture = Path(self.temporary.name) / 'client'
        directory = self.agent.fixture / 'desktop'
        directory.mkdir(parents=True, mode=0o700)
        self.installation = 'desktop-' + 'a' * 32
        self.preferences = directory / 'desktop.json'
        self.preferences.write_text(json.dumps({'installation_id': self.installation}))
        self.preferences.chmod(0o600)
        self.agent.session_lock = threading.RLock()
        self.agent.auto_token = 'b' * 64
        self.agent.auto_account_id = 7
        self.agent.auto_generation = 9
        self.agent.guest_token = 'guest-' + 'd' * 64
        self.agent.transport = Mock()
        self.agent.transport.request.side_effect = [
            (200, {'id': 7, 'enabled': True, 'username': 'unit'}, 'TLSv1.3'),
            (200, [{'device_id': self.installation, 'expires_at': int(time.time()) + 120}], 'TLSv1.3')]
        self.agent.bind = Mock()
        self.agent.unbind = Mock()
        self.agent.p2p = Mock()

    def restore(self):
        with patch('agent.verify_native_peer') as verified:
            value = self.agent.resume_session({'installation_id': self.installation}, 123, os.getuid())
            verified.assert_called_once()
            return value

    def test_restores_existing_login_with_tls_revalidation_and_no_mutation(self):
        before = self.preferences.read_bytes()
        value = self.restore()
        self.assertEqual(value['session']['token'], self.agent.auto_token)
        self.assertEqual(value['session']['account']['id'], 7)
        self.assertEqual(self.agent.transport.request.call_count, 2)
        self.assertEqual(self.preferences.read_bytes(), before)
        self.agent.bind.assert_not_called()
        self.agent.unbind.assert_not_called()
        self.agent.p2p.close_all.assert_not_called()

    def test_no_login_does_not_use_a_test_password_or_contact_server(self):
        self.agent.auto_token = None
        self.assertIsNone(self.restore()['session'])
        self.assertEqual(self.restore()['guest_token'], self.agent.guest_token)
        self.agent.transport.request.assert_not_called()

    def test_revoked_or_expired_session_is_not_restored(self):
        self.agent.transport.request.side_effect = [(401, {}, 'TLSv1.3')]
        self.assertIsNone(self.restore()['session'])
        self.agent.transport.request.side_effect = [
            (200, {'id': 7, 'enabled': True}, 'TLSv1.3'),
            (200, [{'device_id': self.installation, 'expires_at': 1}], 'TLSv1.3')]
        self.assertIsNone(self.restore()['session'])

    def test_other_installations_and_accounts_cannot_restore(self):
        with patch('agent.verify_native_peer'), self.assertRaises(Denied):
            self.agent.resume_session({'installation_id': 'desktop-' + 'c' * 32}, 123, os.getuid())
        self.agent.transport.request.assert_not_called()
        self.agent.transport.request.side_effect = [(200, {'id': 8, 'enabled': True}, 'TLSv1.3')]
        with self.assertRaises(Denied):
            self.restore()

    def test_missing_or_duplicate_matching_device_cannot_restore(self):
        for devices in ([], [{'device_id': self.installation, 'expires_at': True}],
                        [{'device_id': self.installation, 'expires_at': int(time.time()) + 120}] * 2):
            self.agent.transport.request.side_effect = [(200, {'id': 7, 'enabled': True}, 'TLSv1.3'),
                                                       (200, devices, 'TLSv1.3')]
            self.assertIsNone(self.restore()['session'])

    def test_transient_failure_preserves_login_and_live_connections(self):
        self.agent.transport.request.side_effect = OSError('synthetic outage')
        with self.assertRaises(OSError):
            self.restore()
        self.assertEqual(self.agent.auto_token, 'b' * 64)
        self.agent.unbind.assert_not_called()
        self.agent.p2p.close_all.assert_not_called()

    def test_logout_or_relogin_during_validation_does_not_resurrect_old_token(self):
        def changed(*_args, **_kwargs):
            self.agent.auto_generation += 1
            return 200, [{'device_id': self.installation, 'expires_at': int(time.time()) + 120}], 'TLSv1.3'
        count = 0
        def request(*args, **kwargs):
            nonlocal count
            count += 1
            return (200, {'id': 7, 'enabled': True}, 'TLSv1.3') if count == 1 else changed(*args, **kwargs)
        self.agent.transport.request.side_effect = request
        with self.assertRaises(Denied) as failure:
            self.restore()
        self.assertEqual(failure.exception.status, 409)

    def test_broadly_readable_installation_preferences_are_rejected(self):
        self.preferences.chmod(0o644)
        with self.assertRaises(Denied):
            self.restore()
        self.agent.transport.request.assert_not_called()

    def test_diagnostic_interface_cannot_dump_a_session(self):
        with self.assertRaises(Denied) as failure:
            self.agent.diagnostic({'op': 'resume-session'})
        self.assertEqual(failure.exception.status, 404)
        with self.assertRaises(Denied):
            self.agent.diagnostic({'op': 'guest-session'})


class NativePeerTests(unittest.TestCase):
    def test_peer_must_be_same_uid_and_the_exact_installed_executable_inode(self):
        uid = os.getuid()
        binary = Mock()
        binary.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o700, st_uid=uid,
                                                   st_dev=1, st_ino=2)
        with patch('agent.Path') as path:
            path.return_value.stat.return_value = SimpleNamespace(st_uid=uid)
            path.return_value.joinpath.return_value.stat.return_value = SimpleNamespace(st_dev=1, st_ino=2)
            verify_native_peer(binary, 123, uid)
            for pid, user in [(123, uid + 1), (0, uid), (True, uid)]:
                with self.assertRaises(Denied):
                    verify_native_peer(binary, pid, user)
            path.return_value.joinpath.return_value.stat.return_value = SimpleNamespace(st_dev=1, st_ino=3)
            with self.assertRaises(Denied):
                verify_native_peer(binary, 123, uid)
            binary.lstat.return_value.st_mode = stat.S_IFLNK | 0o700
            with self.assertRaises(Denied):
                verify_native_peer(binary, 123, uid)


if __name__ == '__main__':
    unittest.main()
