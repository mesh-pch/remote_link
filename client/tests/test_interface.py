"""Automatic physical-NIC discovery, without routes or VPN mutations."""
import json
import errno
import unittest
from pathlib import Path
from unittest.mock import patch
from config import interface


class InterfaceTests(unittest.TestCase):
    def select(self, selected, main, physical=('wlan0',), state='UP'):
        rows = [{'ifname': name, 'operstate': state, 'addr_info': [
            {'family': 'inet', 'scope': 'global', 'local': address, 'prefixlen': 24}]}
            for name, address in [('tun0', '10.251.1.1'), ('wlan0', '192.168.1.20'),
                                  ('eth0', '192.168.2.20'), ('br-fake', '172.19.0.1')]]
        def exists(path):
            return path.name == 'device' and path.parent.name in physical
        def resolved(path):
            return Path('/sys/devices/pci0000/net/' + path.name)
        with patch('config.subprocess.check_output', side_effect=[json.dumps(rows), json.dumps(main),
                                                                 json.dumps([selected])]) as commands, \
                patch.object(Path, 'exists', exists), patch.object(Path, 'resolve', resolved):
            result = interface('192.0.2.10')
            for call in commands.call_args_list:
                self.assertNotIn('add', call.args[0])
                self.assertNotIn('del', call.args[0])
            return result

    def test_vpn_selected_route_does_not_hide_the_real_default_nic(self):
        result = self.select({'dev': 'tun0'}, [{'dst': 'default', 'dev': 'wlan0', 'metric': 600}])
        self.assertEqual(result['name'], 'wlan0')
        self.assertEqual(result['host'], '192.168.1.20')
        self.assertFalse(result['simulated'])

    def test_vpn_bridge_or_down_nic_never_becomes_a_fallback(self):
        for physical, state in [((), 'UP'), (('wlan0',), 'DOWN')]:
            with self.assertRaises(OSError) as failure:
                self.select({'dev': 'tun0'}, [{'dst': 'default', 'dev': 'tun0'}], physical, state)
            self.assertEqual(failure.exception.errno, errno.ENETUNREACH)
        with self.assertRaises(OSError) as failure:
            self.select({'dev': 'br-fake'}, [{'dst': 'default', 'dev': 'br-fake'}])
        self.assertEqual(failure.exception.errno, errno.ENETUNREACH)

    def test_lowest_physical_metric_wins_without_changing_os_policy(self):
        result = self.select({'dev': 'tun0'}, [{'dst': 'default', 'dev': 'wlan0', 'metric': 600},
            {'dst': 'default', 'dev': 'eth0', 'metric': 100}], ('wlan0', 'eth0'))
        self.assertEqual(result['name'], 'eth0')

    def test_on_link_physical_route_remains_usable_without_default(self):
        result = self.select({'dev': 'wlan0', 'prefsrc': '192.168.1.20'}, [])
        self.assertEqual(result['name'], 'wlan0')
