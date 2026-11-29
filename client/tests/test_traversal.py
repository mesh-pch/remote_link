import unittest
from p2p import traversal_description, reachable_description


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
        self.assertEqual([int(row[5]) for row in hints], list(range(10003, 10018, 2)))
        self.assertTrue(all(row[4] == '203.0.113.10' and row[7] == 'srflx' for row in hints))
        self.assertNotIn('relay', value)
        self.assertNotIn(' tcp ', value)
        self.assertLessEqual(value.count('a=candidate:'), 24)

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


if __name__ == '__main__':
    unittest.main()
