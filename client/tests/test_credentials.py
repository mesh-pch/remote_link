"""Credential rollover/replay tests. No listeners or real credentials."""
import tempfile
import unittest
from pathlib import Path
from credentials import ClientCredentials, DeviceCredentials, OVERLAP, TTL
from identity import Identity


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.identity = Identity(Path(self.directory.name) / 'device.key')
        self.now = 100.0
        self.server = DeviceCredentials(lambda: self.now, lambda: self.now)
        self.client = ClientCredentials(self.identity, lambda: self.now)
        self.client.install(self.server.issue('pc1'))

    def tearDown(self):
        self.directory.cleanup()

    def envelope(self, **changes):
        return self.client.envelope('pc1', 'heartbeat', changes)

    def verify(self, request):
        self.server.verify('pc1', self.identity.public, request)

    def exchange(self, request):
        self.verify(request)
        return {'ok': True, 'device_credential': self.server.renew('pc1', request['credential_epoch'])}

    def test_stolen_bearer_static_enrollment_key_and_mutated_body_cannot_authorize(self):
        request = self.envelope()
        for changed in ({**request, 'device_proof': '0' * 128}, {**request, 'op': 'prepare'},
                        {'op': 'heartbeat', 'node': 'pc1', 'agent_key': 'a' * 64}):
            with self.assertRaises(ValueError):
                self.verify(changed)
        self.verify(request)
        with self.assertRaises(ValueError):
            self.verify(request)

    def test_hot_rollover_has_overlap_but_never_resets_identity(self):
        previous = self.client.token
        self.now += 300
        self.client.request('pc1', 'heartbeat', {}, self.exchange)
        self.assertEqual(self.client.epoch, 2)
        self.assertNotEqual(self.client.token, previous)
        self.assertIs(self.client.device, self.identity)
        self.assertEqual(self.server.devices['pc1']['previous']['until'], self.now + OVERLAP)

    def test_replay_nonce_remains_rejected_after_rotation(self):
        self.now += 300
        captured = self.envelope()
        self.verify(captured)
        self.client.request('pc1', 'heartbeat', {}, self.exchange)
        with self.assertRaises(ValueError):
            self.verify(captured)

    def test_lost_response_can_resume_without_allowing_old_business_credentials(self):
        self.now += 300
        request = self.client.envelope('pc1', 'credential-renew', {})
        self.exchange(request)  # response lost, client keeps generation one
        self.now += OVERLAP + 2
        with self.assertRaises(ValueError):
            self.verify(self.envelope())
        self.client.request('pc1', 'heartbeat', {}, self.exchange)
        self.assertEqual(self.client.epoch, 2)
        self.verify(self.envelope())

    def test_network_failure_keeps_valid_old_token_but_does_not_extend_expiry(self):
        self.now += 300
        previous, deadline = self.client.token, self.client.expires
        def exchange(request):
            if request['op'] == 'credential-renew':
                raise OSError('temporary network outage')
            self.verify(request)
            return {'ok': True}
        self.assertTrue(self.client.request('pc1', 'heartbeat', {}, exchange)['ok'])
        self.assertEqual((self.client.token, self.client.expires), (previous, deadline))
        self.now = deadline
        with self.assertRaises(ValueError):
            self.client.request('pc1', 'heartbeat', {}, exchange)

    def test_round_trip_is_subtracted_and_invalid_renewal_cannot_replace_good_state(self):
        value = self.server.response('pc1')
        started = self.now
        self.now += 5
        self.client.install(value, started)
        self.assertEqual(self.client.expires, started + TTL)
        previous = (self.client.token, self.client.expires)
        with self.assertRaises(ValueError):
            self.client.install({**value, 'valid_for': TTL + 1})
        self.assertEqual((self.client.token, self.client.expires), previous)

    def test_default_clock_uses_boottime_when_available(self):
        import time
        from unittest.mock import patch
        from credentials import monotonic_clock
        default_client = ClientCredentials(self.identity)
        self.assertIs(default_client.clock, monotonic_clock)
        if hasattr(time, 'CLOCK_BOOTTIME'):
            with patch('credentials.time.clock_gettime', return_value=12345.5) as mock_get:
                self.assertEqual(monotonic_clock(), 12345.5)
                mock_get.assert_called_once_with(time.CLOCK_BOOTTIME)
