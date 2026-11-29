"""Diagnostic privacy and bounds, without devices, listeners or credentials."""
import json
import threading
import unittest
from types import SimpleNamespace
from close_history import CloseHistory, history


class CloseHistoryTests(unittest.TestCase):
    def test_lan_cleanup_does_not_erase_previous_desktop_reason(self):
        store = CloseHistory()
        store.record('a' * 64, {'mode': 'desktop', 'reason': 'peer_heartbeat_timeout'})
        store.record('b' * 64, {'mode': 'lan', 'reason': 'local_stop'})
        value = store.snapshot()
        self.assertEqual(value['last_by_mode']['desktop']['reason'], 'peer_heartbeat_timeout')
        self.assertEqual(value['last_by_mode']['lan']['reason'], 'local_stop')
        self.assertEqual(len(value['recent']), 2)

    def test_history_is_bounded_and_never_returns_the_lease_or_other_payloads(self):
        store = CloseHistory()
        lease = 'a' * 64
        for epoch in range(100):
            store.record(lease, {'mode': 'desktop', 'reason': 'local_stop',
                'authorization_epoch': epoch, 'token': 'synthetic-secret',
                'private_key': 'synthetic-private-key', 'sdp': 'no-desktop-content'})
        value = store.snapshot()
        self.assertEqual(len(value['recent']), 32)
        self.assertEqual(value['recent'][0]['authorization_epoch'], 68)
        encoded = json.dumps(value)
        for forbidden in (lease, 'synthetic-secret', 'private_key', 'no-desktop-content'):
            self.assertNotIn(forbidden, encoded)
        self.assertEqual(len(value['recent'][0]['session_fingerprint']), 16)

    def test_arbitrary_error_strings_and_nonfinite_numbers_do_not_leak(self):
        store = CloseHistory()
        store.record('unit', {'mode': 'desktop', 'reason': 'token=synthetic-secret',
                             'heartbeat_age_seconds': float('nan'), 'connection_state': 'secret-state'})
        value = store.snapshot()['recent'][0]
        self.assertEqual(value['reason'], 'unknown')
        self.assertNotIn('heartbeat_age_seconds', value)
        self.assertNotIn('connection_state', value)
        store.record('unit', {'mode': 'desktop', 'reason': 'coordinator_denied_401'})
        self.assertEqual(store.snapshot()['recent'][-1]['reason'], 'coordinator_denied_401')

    def test_snapshot_is_detached_and_mode_count_is_bounded(self):
        store = CloseHistory()
        store.record('unit', {'mode': 'desktop', 'reason': 'viewer_cleanup', 'return_code': -15})
        value = store.snapshot()
        value['recent'][0]['reason'] = 'tampered'
        value['last_by_mode']['desktop']['return_code'] = 999
        self.assertEqual(store.snapshot()['last_by_mode']['desktop']['reason'], 'viewer_cleanup')
        self.assertEqual(store.snapshot()['recent'][0]['return_code'], -15)
        store.record('unit', {'mode': 'foreign-unbounded-key', 'reason': 'local_stop'})
        self.assertEqual(len(store.snapshot()['last_by_mode']), 1)

    def test_concurrent_record_and_snapshot_keep_valid_bounded_rows(self):
        store = CloseHistory()
        def writer():
            for i in range(100):
                store.record(str(i), {'mode': 'ssh', 'reason': 'local_stop'})
                self.assertLessEqual(len(store.snapshot()['recent']), 32)
        threads = [threading.Thread(target=writer) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(store.snapshot()['recent']), 32)

    def test_agent_owns_one_history_instance(self):
        agent = SimpleNamespace()
        self.assertIs(history(agent), history(agent))

    def test_stream_causes_and_transport_counters_are_retained_without_payloads(self):
        store = CloseHistory()
        for reason in ('local_stream_eof', 'local_stream_stalled', 'local_stream_cancelled', 'local_stream_error'):
            store.record('unit', {'mode': 'desktop', 'reason': reason, 'heartbeat_pings': 7,
                'heartbeat_replies': 3, 'heartbeat_rtt_ms': 18.2, 'marker_buffered_bytes': 88,
                'sent_bytes': 12345, 'received_bytes': 67890, 'payload': 'private'})
            row = store.snapshot()['recent'][-1]
            self.assertEqual(row['reason'], reason)
            self.assertEqual(row['heartbeat_pings'], 7)
            self.assertEqual(row['heartbeat_replies'], 3)
            self.assertEqual(row['heartbeat_rtt_ms'], 18.2)
            self.assertEqual(row['marker_buffered_bytes'], 88)
            self.assertEqual(row['sent_bytes'], 12345)
            self.assertEqual(row['received_bytes'], 67890)
            self.assertNotIn('payload', row)
        store.record('unit', {'mode': 'desktop', 'reason': 'local_stop',
            'heartbeat_pings': True, 'sent_bytes': -1, 'received_bytes': 2**63,
            'heartbeat_rtt_ms': float('inf'), 'marker_buffered_bytes': 'secret'})
        self.assertEqual(set(store.snapshot()['recent'][-1]),
                         {'mode', 'reason', 'at', 'session_fingerprint'})

    def test_malformed_diagnostics_never_break_session_cleanup(self):
        store = CloseHistory()
        for value in (None, [], 'secret', {'mode': []}, {'mode': {}}):
            store.record('unit', value)
        self.assertEqual(store.snapshot()['recent'], [])
        store.record('\ud800', {'mode': 'desktop', 'reason': ['secret'],
                                'connection_state': [], 'ice_state': {},
                                'heartbeat_age_seconds': 10 ** 1000})
        self.assertEqual(store.snapshot()['recent'][0]['reason'], 'unknown')
        self.assertNotIn('session_fingerprint', store.snapshot()['recent'][0])
        self.assertNotIn('heartbeat_age_seconds', store.snapshot()['recent'][0])


if __name__ == '__main__':
    unittest.main()
