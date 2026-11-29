"""Renewal and local guest-boundary tests: no listeners or real credentials."""
import threading
import time
import unittest
from unittest.mock import Mock, patch
from agent import RealAgent
from remote import Agent, Denied


class AccountSessionTests(unittest.TestCase):
    def setUp(self):
        self.agent = RealAgent.__new__(RealAgent)
        self.agent.account_lock = threading.RLock()
        self.agent.session_lock = threading.RLock()
        self.agent.auto_token, self.agent.auto_account_id = 'a' * 64, 7
        self.agent.auto_generation = 4
        self.agent.account_session_expiry = int(time.time()) + 3599
        self.agent.account_renew_next = 0.0
        self.agent.account_renew_count = 0
        self.agent.account_renew_error = None
        self.agent.guest_token = 'guest-' + 'b' * 64
        self.agent.auto_paused = True  # Paused LAN does not pause account renewal.
        self.agent.p2p, self.agent.bind, self.agent.unbind = Mock(), Mock(), Mock()
        self.session = {'token': self.agent.auto_token, 'account': {'id': 7, 'enabled': True},
                        'expires_at': int(time.time()) + 28800}
        self.agent.rpc = Mock(return_value={'ok': True, 'session': self.session})

    def test_early_renewal_preserves_token_generation_and_connections(self):
        before = self.agent.auto_token, self.agent.auto_generation
        result = self.agent.account_tick()
        self.assertTrue(result['renewed'])
        self.agent.rpc.assert_called_once_with('account-session-renew')
        self.assertEqual((self.agent.auto_token, self.agent.auto_generation), before)
        self.assertEqual(self.agent.account_session_expiry, self.session['expires_at'])
        self.agent.bind.assert_not_called()
        self.agent.unbind.assert_not_called()
        self.agent.p2p.close_all.assert_not_called()
        self.assertNotIn('token', result)

    def test_not_due_or_logged_out_does_not_contact_server(self):
        self.agent.account_session_expiry += 3601
        self.assertFalse(self.agent.account_tick()['renewed'])
        self.agent.auto_token = None
        self.assertFalse(self.agent.account_tick(force=True)['logged_in'])
        self.agent.rpc.assert_not_called()

    def test_current_invalid_heartbeat_revokes_account_and_restart_permission(self):
        self.agent.desktop_available = Mock(return_value=True)
        self.agent.rpc.return_value = {'ok':True,'account_invalid':True}
        self.agent.account_heartbeat()
        self.agent.unbind.assert_called_once_with()

    def test_old_inflight_heartbeat_cannot_revoke_a_newly_bound_login(self):
        self.agent.desktop_available = Mock(return_value=True)
        def newly_bound(*args, **kwargs):
            self.agent.auto_token='d'*64
            self.agent.auto_generation+=1
            return {'ok':True,'account_invalid':True}
        self.agent.rpc.side_effect=newly_bound
        self.agent.account_heartbeat()
        self.agent.unbind.assert_not_called()
        self.assertEqual(self.agent.auto_token,'d'*64)

    def test_unbound_heartbeat_cannot_sign_out_a_concurrently_restored_account(self):
        self.agent.desktop_available = Mock(return_value=True)
        self.agent.auto_token=None
        def restored(*args, **kwargs):
            self.agent.auto_token='e'*64
            return {'ok':True,'account_invalid':True}
        self.agent.rpc.side_effect=restored
        self.agent.account_heartbeat()
        self.agent.unbind.assert_not_called()

    def test_retry_is_bounded_and_network_or_backend_failure_does_not_logout(self):
        before = self.agent.account_session_expiry
        for failure in (OSError('synthetic'), Denied(503, 'backend unavailable')):
            self.agent.account_renew_next = 0
            self.agent.rpc.reset_mock()
            self.agent.rpc.side_effect = failure
            result = self.agent.account_tick()
            self.assertEqual(result['status'], 503)
            self.assertEqual(self.agent.account_session_expiry, before)
            self.assertEqual(self.agent.account_renew_error, 'retrying')
            self.agent.unbind.assert_not_called()
            self.agent.p2p.close_all.assert_not_called()
            self.agent.account_tick()
            self.assertEqual(self.agent.rpc.call_count, 1)

    def test_revocation_or_service_expiry_cannot_be_silently_renewed(self):
        for status in (401, 402, 403):
            self.agent.rpc.side_effect = Denied(status, 'revoked')
            self.agent.unbind.reset_mock()
            self.assertFalse(self.agent.account_tick(force=True)['logged_in'])
            self.agent.unbind.assert_called_once()

    def test_mismatched_expired_or_invalid_response_is_never_installed(self):
        before = self.agent.account_session_expiry
        for session in (dict(self.session, token='c' * 64),
                        dict(self.session, account={'id': 8, 'enabled': True}),
                        dict(self.session, expires_at=True), dict(self.session, expires_at=1)):
            self.agent.rpc.return_value = {'session': session}
            self.assertEqual(self.agent.account_tick(force=True)['status'], 503)
            self.assertEqual(self.agent.account_session_expiry, before)

    def test_logout_race_does_not_restore_an_old_session(self):
        def changed(*_args):
            self.agent.auto_generation += 1
            return {'session': self.session}
        self.agent.rpc.side_effect = changed
        self.assertEqual(self.agent.account_tick(force=True)['status'], 409)
        self.assertEqual(self.agent.account_renew_count, 0)

    def test_local_hard_expiry_cannot_be_paused_by_network_or_retry_backoff(self):
        self.agent.account_renew_next = time.monotonic() + 60
        expiry = self.agent.account_session_expiry
        with patch('agent.time.time', return_value=expiry):
            result = self.agent.account_tick(allow_network=False)
        self.assertEqual(result['status'], 401)
        self.assertFalse(result['logged_in'])
        self.agent.unbind.assert_called_once()
        self.agent.rpc.assert_not_called()
        self.assertEqual(self.agent.account_renew_count, 0)

    def test_local_check_does_not_contact_server_or_close_a_still_valid_session(self):
        self.assertTrue(self.agent.account_tick(allow_network=False)['logged_in'])
        self.agent.rpc.assert_not_called()
        self.agent.unbind.assert_not_called()
        self.agent.p2p.close_all.assert_not_called()

    def test_expired_access_schedules_device_recovery_but_logout_revokes_it(self):
        self.agent.advertisement = Mock()
        self.agent.recovery = Mock()
        with patch.object(Agent, 'unbind', return_value={'ok': True}):
            RealAgent.unbind(self.agent, forget=False)
        self.agent.recovery.schedule_resume.assert_called_once_with()
        self.agent.recovery.forget.assert_not_called()
        self.agent.recovery.reset_mock()
        with patch.object(Agent, 'unbind', return_value={'ok': True}):
            RealAgent.unbind(self.agent)
        self.agent.recovery.forget.assert_called_once_with()
        self.agent.recovery.schedule_resume.assert_not_called()

    def test_expiry_during_failed_renewal_is_terminal_even_if_server_is_unavailable(self):
        expiry = self.agent.account_session_expiry
        self.agent.rpc.side_effect = OSError('offline fixture')
        with patch('agent.time.time', side_effect=[expiry - 1, expiry]):
            result = self.agent.account_tick(force=True)
        self.assertFalse(result['logged_in'])
        self.assertEqual(result['status'], 401)
        self.agent.unbind.assert_called_once()
        self.assertEqual(self.agent.account_session_expiry, expiry)

    def test_forced_renewal_and_invalid_deadline_cannot_resurrect_an_expired_login(self):
        for expiry in (0, True, 1):
            self.agent.account_session_expiry = expiry
            self.agent.unbind.reset_mock()
            self.assertFalse(self.agent.account_tick(force=True)['logged_in'])
            self.agent.unbind.assert_called_once()
        self.agent.rpc.assert_not_called()

    def test_only_valid_local_guest_capability_is_accepted(self):
        self.agent.local_account(self.agent.guest_token)
        self.agent.local_account(self.agent.auto_token)
        for value in (None, 'guest-' + 'c' * 64, '123456', 'a' * 63):
            with self.assertRaises(Denied):
                self.agent.local_account(value)

    def test_local_guest_capability_is_not_uploaded_or_used_for_account_operations(self):
        with patch.object(Agent, 'rpc', return_value={'ok': True}) as call:
            RealAgent.rpc(self.agent, 'prepare', token=self.agent.guest_token, code='123456')
            call.assert_called_once_with('prepare', token=None, code='123456')
            for op in ('bind', 'preferences', 'account-session-renew'):
                with self.assertRaises(Denied):
                    RealAgent.rpc(self.agent, op, token=self.agent.guest_token)


if __name__ == '__main__':
    unittest.main()
