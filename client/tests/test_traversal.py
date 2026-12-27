import unittest
from p2p import (
    IcePacingGate,
    answer_pacing_delay,
    dense_srflx_description,
    reachable_description,
    sdp_nat_remapped,
    traversal_description,
)


class TraversalTests(unittest.TestCase):
    SDP = ('v=0\r\na=candidate:base 1 udp 1000 192.168.1.2 40000 typ host\r\n'
        'a=candidate:map 1 udp 900 203.0.113.10 10001 typ srflx raddr 192.168.1.2 rport 40000\r\n'
        'a=end-of-candidates\r\n')

    def test_default_does_not_change_docker_or_invent_success(self):
        self.assertEqual(traversal_description(self.SDP), self.SDP)

    def test_hints_only_same_mapped_ip_bounded_ports_and_candidate_count(self):
        value = traversal_description(self.SDP, 8)
        hints = [line.split() for line in value.splitlines() if line.startswith('a=candidate:mapp')]
        self.assertEqual(len(hints), 8)
        self.assertEqual([int(row[5]) for row in hints], list(range(10002, 10010)))
        self.assertTrue(all(row[4] == '203.0.113.10' and row[7] == 'srflx' for row in hints))
        self.assertNotIn('relay', value)
        self.assertNotIn(' tcp ', value)
        self.assertLessEqual(value.count('a=candidate:'), 24)

    def test_dense_srflx_fills_missing_odd_ports_for_remapped_peer_only(self):
        # Simulate an older stride-2 peer advertising 10001, 10003, ..., 10017 (remapped from rport 40000).
        legacy = self.SDP.replace('a=end-of-candidates', '\r\n'.join(
            f'a=candidate:mapp{i} 1 udp {900 - 100 * i} 203.0.113.10 {10001 + 2 * i} typ srflx raddr 192.168.1.2 rport 40000'
            for i in range(1, 9)
        ) + '\r\na=end-of-candidates')
        expanded = dense_srflx_description(legacy, 8)
        ports = sorted(int(line.split()[5]) for line in expanded.splitlines()
                       if line.startswith('a=candidate:') and ' typ srflx' in line)
        self.assertEqual(ports, list(range(10001, 10018)))
        self.assertLessEqual(expanded.count('a=candidate:'), 24)
        # Port-preserving cone peer (port == rport) is untouched.
        preserved = self.SDP.replace('10001 typ srflx raddr 192.168.1.2 rport 40000',
                                     '40000 typ srflx raddr 192.168.1.2 rport 40000')
        self.assertEqual(dense_srflx_description(preserved, 8), preserved)

    def test_out_of_range_window_or_ports_do_not_trigger_unbounded_scanning(self):
        for window in [True, -1, 9, 1000]:
            with self.assertRaises(ValueError):
                traversal_description(self.SDP, window)
        value = traversal_description(self.SDP.replace('10001', '65535'), 8)
        self.assertNotIn('mapp', value)

    def test_global_bound_and_rfc_foundation_with_multiple_candidates(self):
        import re
        original = self.SDP.replace('candidate:map ', 'candidate:' + 'a' * 32 + ' ')
        extra = 'a=candidate:other 1 udp 800 198.51.100.20 30000 typ srflx\r\n'
        original = original.replace('a=end-of-candidates', extra + 'a=end-of-candidates')
        result = traversal_description(original, 8)
        self.assertEqual(result.count('a=candidate:'), original.count('a=candidate:') + 8)
        for line in result.splitlines():
            if line.startswith('a=candidate:'):
                self.assertRegex(line.split()[0].split(':')[1], re.compile(r'^[A-Za-z0-9+/]{1,32}$'))
        private = self.SDP.replace('203.0.113.10', '192.168.1.2')
        self.assertEqual(traversal_description(private, 8), private)

    def test_private_host_checks_only_for_actual_physical_lan(self):
        import ipaddress
        self.assertEqual(reachable_description(self.SDP), self.SDP)
        same = ipaddress.ip_network('192.168.1.0/24')
        self.assertEqual(reachable_description(self.SDP, same), self.SDP)
        other = ipaddress.ip_network('192.168.20.0/24')
        result = reachable_description(self.SDP, other)
        self.assertNotIn('typ host', result)
        self.assertIn('typ srflx', result)
        private_only = self.SDP.split('a=candidate:map')[0] + 'a=end-of-candidates\r\n'
        self.assertEqual(reachable_description(private_only, other), private_only)
        # Same public NAT IP (multi-VLAN office without hairpinning) keeps private host candidates.
        self.assertEqual(reachable_description(self.SDP, other, {'203.0.113.10'}), self.SDP)
        # Different public NAT IP still prunes off-LAN private host candidates.
        different_nat = reachable_description(self.SDP, other, {'198.51.100.20'})
        self.assertNotIn('typ host', different_nat)
        self.assertIn('typ srflx', different_nat)

    def test_nat_remapped_detection_and_answer_pacing_delay(self):
        preserved = self.SDP.replace('10001 typ srflx raddr 192.168.1.2 rport 40000',
                                     '40000 typ srflx raddr 192.168.1.2 rport 40000')
        self.assertTrue(sdp_nat_remapped(self.SDP))
        self.assertFalse(sdp_nat_remapped(preserved))
        self.assertFalse(sdp_nat_remapped('v=0\r\na=candidate:base 1 udp 1000 192.168.1.2 40000 typ host\r\n'))
        # Cone Answerer + remapping Offerer: wait for Offerer to open outbound pinhole first
        self.assertGreater(answer_pacing_delay(preserved, self.SDP), 1.0)
        # Remapping Answerer + Cone Offerer: Answerer must send immediately to open its own pinhole
        self.assertEqual(answer_pacing_delay(self.SDP, preserved), 0.0)
        # Both remapping: short alignment window
        self.assertGreater(answer_pacing_delay(self.SDP, self.SDP), 0.0)
        # Same-LAN / no srflx: no delay
        self.assertEqual(answer_pacing_delay(preserved, preserved), 0.0)

    def test_ice_pacing_gate_holds_wan_only_and_flushes_on_first_inbound(self):
        sent = []
        received = []

        class FakeTransport:
            def sendto(self, data, addr=None):
                sent.append((data, addr))
            def is_closing(self):
                return False

        class FakeProtocol:
            def datagram_received(self, data, source):
                received.append((data, source))

        gate = IcePacingGate(stun_host='203.0.113.10')
        tr, pr = FakeTransport(), FakeProtocol()
        gate.attach(tr, pr)

        # STUN server and private LAN packets pass immediately
        tr.sendto(b'stun', ('203.0.113.10', 34780))
        tr.sendto(b'lan', ('192.168.1.2', 40000))
        self.assertEqual(len(sent), 2)

        # WAN peer probes are held while gate is closed (93.184.216.34 = example.com)
        tr.sendto(b'probe1', ('93.184.216.34', 7679))
        tr.sendto(b'probe2', ('93.184.216.34', 7681))
        self.assertEqual(len(sent), 2)

        # STUN reply does NOT prematurely release the gate
        pr.datagram_received(b'stun_resp', ('203.0.113.10', 34780))
        self.assertFalse(gate.released)
        self.assertEqual(len(sent), 2)

        # First inbound peer datagram immediately releases and flushes queued WAN probes
        pr.datagram_received(b'peer_check', ('93.184.216.34', 7679))
        self.assertTrue(gate.released)
        self.assertEqual(len(sent), 4)
        self.assertEqual(sent[2], (b'probe1', ('93.184.216.34', 7679)))
        self.assertEqual(sent[3], (b'probe2', ('93.184.216.34', 7681)))
        self.assertEqual(len(received), 2)

    def test_signal_upload_retries_transient_errors_with_identical_signed_description(self):
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import patch
        from p2p import Link

        signs = []
        calls = []

        class FakeDevice:
            def sign(self, lease, kind, sdp):
                desc = {'lease': lease, 'kind': kind, 'sdp': sdp, 'sig': 'deadbeef'}
                signs.append(desc)
                return desc

        def fake_rpc(op, **kwargs):
            calls.append((op, kwargs))
            if len(calls) == 1:
                raise TimeoutError('cross-border timeout')
            if len(calls) == 2:
                raise OSError('reset by peer')
            return {'ok': True}

        link = Link.__new__(Link)
        link.lease = 'a' * 64
        link.closed = False
        link.engine = SimpleNamespace(agent=SimpleNamespace(device=FakeDevice(), rpc=fake_rpc))

        async def fast_sleep(_delay):
            return None

        with patch('p2p.asyncio.sleep', side_effect=fast_sleep):
            asyncio.run(link._upload_signal('offer', 'v=0\r\n'))

        self.assertEqual(len(signs), 1)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(c[1]['description'] is signs[0] for c in calls))

    def test_signal_upload_does_not_retry_client_denial(self):
        import asyncio
        from types import SimpleNamespace
        from wire import Denied
        from p2p import Link

        calls = []

        class FakeDevice:
            def sign(self, lease, kind, sdp):
                return {'lease': lease, 'kind': kind, 'sdp': sdp}

        def fake_rpc(op, **kwargs):
            calls.append(op)
            raise Denied(403, 'forbidden')

        link = Link.__new__(Link)
        link.lease = 'b' * 64
        link.closed = False
        link.engine = SimpleNamespace(agent=SimpleNamespace(device=FakeDevice(), rpc=fake_rpc))

        with self.assertRaises(Denied):
            asyncio.run(link._upload_signal('answer', 'v=0\r\n'))
        self.assertEqual(len(calls), 1)


if __name__ == '__main__':
    unittest.main()
