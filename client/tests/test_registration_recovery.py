"""Signed coordinator recovery fixtures, no network/GUI/services/credentials."""
import tempfile
import json
import ssl
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import RealAgent
from remote import Agent, Denied
from identity import Identity
from credentials import ClientCredentials, DeviceCredentials
import enrollment


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.agent = a = RealAgent.__new__(RealAgent)
        a.account_lock,a.session_lock = threading.RLock(),threading.RLock()
        a.registration_needed,a.registration_next = threading.Event(),0.0
        a.registration_failures,a.registration_recoveries = 0,0
        a.registration_stage,a.registration_last_error,a.registration_log_next = 'metadata',None,0
        a.configuration,a.node = {'name':'synthetic workstation'},'pc1'
        a.interface = {'name':'eth0','host':'192.168.1.2','simulated':True}
        a.ssh_key,a.host_key = 'synthetic ssh key','synthetic host key'
        a.device = Identity(Path(self.directory.name)/'synthetic.key')
        a.identity,a.auto_token,a.auto_account_id = '123456789','a'*64,7
        a.bound_installation_id,a.auto_generation = 'desktop-'+'b'*32,4
        a.account_session_expiry = int(time.time())+3000
        a.guest_token = 'guest-'+'c'*64
        a.device_credentials = SimpleNamespace(clock=lambda:100,expires=200)
        a.p2p,a.unbind = Mock(),Mock()
        self.resume = {'status':'resumed','account_id':7,'installation_id':a.bound_installation_id,
                       'expires_at':a.account_session_expiry}
        a.rpc = Mock(side_effect=[{'nonce':'f'*64}, {'ok':True,'device_id':a.identity,'account_resume':self.resume}])

    def tearDown(self):
        self.directory.cleanup()

    def test_signed_recovery_preserves_account_generation_and_never_restarts_data_links(self):
        a = self.agent
        a.registration_needed.set()
        before = a.auto_token,a.auto_generation,a.identity
        self.assertTrue(a.registration_tick())
        self.assertEqual((a.auto_token,a.auto_generation,a.identity),before)
        a.unbind.assert_not_called()
        a.p2p.close_all.assert_not_called()
        self.assertFalse(a.registration_needed.is_set())
        self.assertEqual(a.registration_recoveries,1)
        values = a.rpc.call_args_list[-1].kwargs
        enrollment.verify(a.node,'f'*64,values)
        self.assertEqual(values['resume'],{'token':a.auto_token,'installation_id':a.bound_installation_id})

    def test_network_outage_has_backoff_without_clearing_local_login_or_extending_expiry(self):
        a = self.agent
        a.registration_needed.set()
        a.rpc.side_effect = OSError('offline fixture')
        expiry = a.account_session_expiry
        self.assertFalse(a.registration_tick())
        self.assertFalse(a.registration_tick())
        self.assertEqual(a.rpc.call_count,1)
        self.assertEqual(a.account_session_expiry,expiry)
        self.assertEqual(a.auto_token,'a'*64)
        self.assertTrue(a.registration_needed.is_set())
        a.unbind.assert_not_called()
        a.p2p.close_all.assert_not_called()

    def test_real_account_revocation_is_not_resurrected_by_device_registration(self):
        self.agent.registration_needed.set()
        self.agent.rpc.side_effect = [{'nonce':'f'*64},{'ok':True,'device_id':'123456789',
                                                              'account_resume':{'status':'invalid'}}]
        self.assertTrue(self.agent.registration_tick())
        self.agent.unbind.assert_called_once()

    def test_wrong_identity_installation_or_expiry_is_never_accepted_as_restored(self):
        for restored in ({**self.resume,'account_id':8},{**self.resume,'installation_id':'other'},
                         {**self.resume,'expires_at':1},{**self.resume,'expires_at':True},None):
            self.agent.rpc.side_effect = [{'nonce':'f'*64},{'ok':True,'device_id':'123456789',
                                                          'account_resume':restored}]
            with self.assertRaises(Denied):
                self.agent.register_current_device(resume=True)
        self.agent.unbind.assert_not_called()

    def test_only_explicit_retryable_device_failure_schedules_recovery(self):
        for error, required in ((Denied(503,'device restart',registration_required=True),True),
                                (Denied(401,'actual account revoked'),False),
                                (Denied(503,'backend outage'),False)):
            self.agent.registration_needed.clear()
            with patch.object(Agent,'rpc',side_effect=error):
                with self.assertRaises(Denied):
                    RealAgent.rpc(self.agent,'heartbeat')
            self.assertEqual(self.agent.registration_needed.is_set(),required)

    def test_expired_local_device_credential_is_retryable_not_account_revocation(self):
        self.agent.device_credentials.expires = 100
        with patch.object(Agent,'rpc') as rpc:
            with self.assertRaises(Denied) as failure:
                RealAgent.rpc(self.agent,'heartbeat')
        self.assertEqual(failure.exception.status,503)
        self.assertTrue(failure.exception.registration_required)
        rpc.assert_not_called()
        self.assertEqual(self.agent.auto_token,'a'*64)

    def test_handshake_close_is_distinct_from_server_rejection_without_exposing_error_contents(self):
        from recovery_diagnostics import snapshot
        a = self.agent
        a.registration_needed.set()
        a.rpc.side_effect = ssl.SSLEOFError(8, 'synthetic-private-token')
        with patch('builtins.print') as log:
            self.assertFalse(a.registration_tick())
            a.registration_next = 0
            self.assertFalse(a.registration_tick())
        self.assertEqual(log.call_count, 1)
        value = snapshot(a, time.monotonic())
        self.assertEqual(value['last_error']['kind'], 'tls_closed')
        self.assertEqual(value['last_error']['stage'], 'challenge')
        self.assertIsNone(value['last_error']['status'])
        self.assertEqual(value['failures'], 2)
        self.assertGreater(value['retry_in_seconds'], 0)
        self.assertNotIn('synthetic-private-token', json.dumps(value) + str(log.call_args))
        a.unbind.assert_not_called()
        a.p2p.close_all.assert_not_called()

    def test_valid_server_error_status_is_preserved_only_in_private_recovery_evidence(self):
        a = self.agent
        a.registration_needed.set()
        a.rpc.side_effect = [{'nonce':'f'*64}, Denied(503,'sensitive server message')]
        with patch('builtins.print'):
            self.assertFalse(a.registration_tick())
        self.assertEqual(a.registration_last_error['stage'], 'hello')
        self.assertEqual(a.registration_last_error['kind'], 'server_denied')
        self.assertEqual(a.registration_last_error['status'], 503)
        self.assertNotIn('sensitive', json.dumps(a.registration_last_error))

    def test_late_recovery_hint_cannot_replace_a_successfully_installed_new_credential(self):
        a = self.agent
        coordinator = DeviceCredentials(clock=lambda: 100, wall=lambda: 100)
        a.device_credentials = ClientCredentials(a.device, clock=lambda: 100)
        a.device_credentials.install(coordinator.issue(a.node))
        old = a.device_credentials.token
        def late_response(_request):
            a.device_credentials.install(coordinator.issue(a.node), bootstrap=True)
            return {'ok': False, 'status': 503, 'error': 'retry', 'registration_required': True}
        a.exchange = Mock(side_effect=late_response)
        with self.assertRaises(Denied) as failure:
            RealAgent.rpc(a, 'heartbeat')
        self.assertEqual(failure.exception.status, 503)
        self.assertFalse(failure.exception.registration_required)
        self.assertFalse(a.registration_needed.is_set())
        self.assertNotEqual(a.device_credentials.token, old)
        self.assertNotIn(old, str(failure.exception))
        self.assertEqual(a.exchange.call_count, 1)
        a.unbind.assert_not_called()
        a.p2p.close_all.assert_not_called()

    def test_current_generation_recovery_hint_still_schedules_signed_enrollment(self):
        a = self.agent
        coordinator = DeviceCredentials(clock=lambda: 100, wall=lambda: 100)
        a.device_credentials = ClientCredentials(a.device, clock=lambda: 100)
        a.device_credentials.install(coordinator.issue(a.node))
        a.exchange = Mock(return_value={'ok': False, 'status': 503, 'error': 'retry',
                                        'registration_required': True})
        with self.assertRaises(Denied) as failure:
            RealAgent.rpc(a, 'heartbeat')
        self.assertTrue(failure.exception.registration_required)
        self.assertTrue(a.registration_needed.is_set())
        self.assertEqual(a.exchange.call_count, 1)

    def test_new_credential_does_not_turn_old_terminal_rejection_into_success_or_recovery(self):
        a = self.agent
        coordinator = DeviceCredentials(clock=lambda: 100, wall=lambda: 100)
        a.device_credentials = ClientCredentials(a.device, clock=lambda: 100)
        a.device_credentials.install(coordinator.issue(a.node))
        def terminal(_request):
            a.device_credentials.install(coordinator.issue(a.node), bootstrap=True)
            return {'ok': False, 'status': 401, 'error': 'invalid proof'}
        a.exchange = Mock(side_effect=terminal)
        with self.assertRaises(Denied) as failure:
            RealAgent.rpc(a, 'heartbeat')
        self.assertEqual(failure.exception.status, 401)
        self.assertFalse(failure.exception.registration_required)
        self.assertFalse(a.registration_needed.is_set())
        self.assertEqual(a.exchange.call_count, 1)


if __name__ == '__main__':
    unittest.main()
