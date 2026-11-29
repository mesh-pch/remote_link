import socket
import unittest
from unittest.mock import Mock, patch

from aioice import stun
from network_diagnostics import Diagnostics, PUBLIC_STUN, address, binding, observe


class DiagnosticsTests(unittest.TestCase):
    interface = {'name': 'eth-test', 'host': '192.168.2.3', 'simulated': False}

    def sample(self, port=45000, ip='198.51.100.82'):
        return {'address': [ip, port], 'rtt_ms': 18}

    def probe(self, samples):
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        stream.getsockname.return_value = ('192.168.2.3', 23456)
        factory, query = Mock(return_value=stream), Mock(side_effect=samples)
        value = observe(factory, self.interface, '203.0.113.10', query)
        factory.assert_called_once_with('udp')
        self.assertEqual([call.args for call in query.call_args_list],
                         [(stream, ('203.0.113.10', 34780)), (stream, PUBLIC_STUN),
                          (stream, ('203.0.113.10', 34780))])
        stream.__exit__.assert_called_once()
        self.assertEqual(value['filtering'], 'not_measured')
        return value

    def test_stable_same_mapping_on_one_socket(self):
        result = self.probe([self.sample()] * 3)
        self.assertEqual(result['mapping'], 'endpoint_independent')
        self.assertEqual(result['rtt_ms'], 18)

    def test_dependent_mapping_and_unchanged_source(self):
        self.assertEqual(self.probe([self.sample(), self.sample(45001), self.sample()])['mapping'],
                         'endpoint_dependent')
        local = self.sample(23456, self.interface['host'])
        self.assertEqual(self.probe([local] * 3)['mapping'], 'no_translation')

    def test_missing_reply_does_not_invent_nat_or_blocked_udp(self):
        for values in ([None] * 3, [self.sample(), None, self.sample()],
                       [None, self.sample(), self.sample()], [self.sample(), self.sample(), None]):
            result = self.probe(values)
            self.assertEqual((result['mapping'], result['reason']), ('unknown', 'incomplete'))

    def test_changed_primary_mapping_does_not_invent_dependent_nat(self):
        result = self.probe([self.sample(), self.sample(45001), self.sample(45002)])
        self.assertEqual((result['mapping'], result['reason']), ('unknown', 'mapping_changed'))

    def test_reject_invalid_addresses(self):
        for value in (None, ['a', 1], ['127.0.0.1', 1], ['0.0.0.0', 1], ['224.0.0.1', 1],
                      ['255.255.255.255', 1], ['::1', 1], ['1.1.1.1', True], ['1.1.1.1', 65536]):
            with self.assertRaises(ValueError): address(value)

    def test_reject_wrong_local_source_without_unbound_fallback(self):
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        stream.getsockname.return_value = ('10.0.0.1', 1234)
        factory, query = Mock(return_value=stream), Mock()
        with self.assertRaises(ValueError): observe(factory, self.interface, '203.0.113.10', query)
        factory.assert_called_once()
        query.assert_not_called()

    def test_cache_and_concurrent_clicks_do_not_start_another_probe(self):
        diagnostic = Diagnostics(Mock())
        with patch('network_diagnostics.observe', return_value={'ok': True}) as probe:
            first = diagnostic.run()
            first['ok'] = False
            self.assertTrue(diagnostic.run()['ok'])
            probe.assert_called_once()
            diagnostic.lock.acquire()
            try:
                with self.assertRaises(ValueError): diagnostic.run()
            finally:
                diagnostic.lock.release()

    def test_binding_ignores_wrong_nonce_source_class_and_invalid_payload(self):
        stream, endpoint = Mock(), ('203.0.113.10', 34780)
        received = []
        def sent(raw, _destination):
            request = stun.parse_message(raw)
            def response(transaction=request.transaction_id, category=stun.Class.RESPONSE):
                return bytes(stun.Message(stun.Method.BINDING, category, transaction_id=transaction,
                    attributes={'XOR-MAPPED-ADDRESS': ('198.51.100.82', 45000)}))
            received.extend([(b'invalid', endpoint), (response(), ('10.0.0.1', 34780)),
                (response(b'x' * 12), endpoint), (response(category=stun.Class.REQUEST), endpoint),
                (b'x' * 1025, endpoint), (response(), endpoint)])
        stream.sendto.side_effect = sent
        stream.recvfrom.side_effect = lambda _size: received.pop(0)
        self.assertEqual(binding(stream, endpoint)['address'], ['198.51.100.82', 45000])
        stream.sendto.assert_called_once()

    def test_timeouts_bounded_and_retry_uses_new_transaction(self):
        stream = Mock()
        stream.recvfrom.side_effect = socket.timeout()
        self.assertIsNone(binding(stream, ('203.0.113.10', 34780)))
        self.assertEqual(stream.sendto.call_count, 2)
        requests = [stun.parse_message(call.args[0]).transaction_id for call in stream.sendto.call_args_list]
        self.assertNotEqual(*requests)

    def test_packet_flood_is_bounded(self):
        stream = Mock()
        stream.recvfrom.return_value = (b'invalid', ('203.0.113.10', 34780))
        self.assertIsNone(binding(stream, ('203.0.113.10', 34780)))
        self.assertEqual(stream.recvfrom.call_count, 64)
