"""Own-socket helper boundaries. No root, firewall edits or external traffic."""
import array
import copy
import errno
import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from egress import OwnSocketEgress, payload
from egress_helper import Helper, receive_descriptor
from egress_policy import Policy, exclusion_mark, physical_address, route_matches
from identity import Identity
from install_egress import copy_owned_tree, unit_text
from transport import PhysicalTransport


def rules(mark=9123):
    rows = [{'table': {'family': 'inet', 'name': 'mihomo'}}]
    for kind in ('nat', 'route'):
        rows += [
            {'chain': {'family': 'inet', 'table': 'mihomo', 'name': kind,
                       'type': kind, 'hook': 'output', 'policy': 'accept'}},
            {'rule': {'family': 'inet', 'table': 'mihomo', 'chain': kind, 'expr': [
                {'match': {'op': '==', 'left': {'meta': {'key': 'mark'}}, 'right': mark}},
                {'counter': {'packets': 1, 'bytes': 40}}, {'return': None}]}}
        ]
    return {'nftables': rows}


class EgressPolicyTests(unittest.TestCase):
    def test_mark_is_discovered_not_hardcoded(self):
        for mark in (1, 9123, 0xffffffff):
            self.assertEqual(exclusion_mark(rules(mark)), mark)

    def test_no_recognized_adapter_never_guesses_mark(self):
        self.assertEqual(exclusion_mark({'nftables': []}), 0)

    def test_mismatching_tcp_udp_and_missing_hooks_rejected(self):
        value = rules()
        value['nftables'][-1]['rule']['expr'][0]['match']['right'] = 123
        with self.assertRaises(ValueError):
            exclusion_mark(value)
        for count in (1, 3, 4):
            with self.subTest(count=count), self.assertRaises(ValueError):
                exclusion_mark({'nftables': rules()['nftables'][:count]})

    def test_ambiguous_chains_and_mutations_before_exclusion_rejected(self):
        value = rules()
        value['nftables'].append(copy.deepcopy(value['nftables'][1]))
        with self.assertRaises(ValueError):
            exclusion_mark(value)
        for action in ({'drop': None}, {'redirect': {'port': 1234}}, {'jump': {'target': 'x'}},
                       {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': 42}}):
            value = rules()
            value['nftables'].insert(2, {'rule': {'family': 'inet', 'table': 'mihomo',
                                               'chain': 'nat', 'expr': [action]}})
            with self.subTest(action=action), self.assertRaises(ValueError):
                exclusion_mark(value)

    def test_invalid_mark_types_and_malformed_rules_rejected(self):
        for mark in (True, 0, -1, 2**32, '0x2024', None):
            with self.subTest(mark=mark), self.assertRaises(ValueError):
                exclusion_mark(rules(mark))
        for value in (None, [], {}, {'nftables': 'bad'}):
            with self.assertRaises(ValueError):
                exclusion_mark(value)

    def test_hardware_address_and_route_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'nic0/device').mkdir(parents=True)
            row = {'ifname': 'nic0', 'operstate': 'UP', 'addr_info': [
                {'family': 'inet', 'scope': 'global', 'local': '192.168.1.20'}]}
            physical_address('nic0', '192.168.1.20', [row], root)
            for nic, host, rows in [('tun0', '192.168.1.20', [row]),
                                    ('nic0', '192.168.1.21', [row]),
                                    ('nic0', '127.0.0.1', [row]),
                                    ('nic0', '192.168.1.20', [{**row, 'operstate': 'DOWN'}])]:
                with self.assertRaises(ValueError):
                    physical_address(nic, host, rows, root)
        good = [{'dev': 'nic0', 'prefsrc': '192.168.1.20'}]
        self.assertTrue(route_matches(good, 'nic0', '192.168.1.20'))
        for rows in ([], good * 2, [{'dev': 'tun0'}], [{'dev': 'nic0', 'type': 'blackhole'}],
                     [{'dev': 'nic0', 'prefsrc': '10.0.0.1'}]):
            self.assertFalse(route_matches(rows, 'nic0', '192.168.1.20'))

    def test_local_service_exception_is_exact_physical_source_only(self):
        route = [{'dev': 'lo', 'type': 'local', 'dst': '192.168.1.20', 'from': '192.168.1.20'}]
        self.assertTrue(route_matches(route, 'nic0', '192.168.1.20', '192.168.1.20'))
        for destination in ('127.0.0.1', '192.168.1.21', '192.0.2.10', None):
            self.assertFalse(route_matches(route, 'nic0', '192.168.1.20', destination))
        self.assertFalse(route_matches([{**route[0], 'dev': 'tun0'}], 'nic0', '192.168.1.20', '192.168.1.20'))

    def test_policy_only_uses_read_only_commands_and_refresh_failure_closed(self):
        now = [100.]
        reader = Mock(side_effect=[rules(), [], [{'dev': 'nic0', 'prefsrc': '192.168.1.20'}],
                                   ValueError('policy unavailable')])
        policy = Policy(reader=reader, clock=lambda: now[0])
        with patch('egress_policy.physical_address'):
            self.assertEqual(policy.select('nic0', '192.168.1.20', '192.0.2.10'), 9123)
            now[0] += 3
            with self.assertRaises(ValueError):
                policy.select('nic0', '192.168.1.20', '192.0.2.10')
        self.assertEqual(reader.call_args_list[0].args[0], ['/usr/sbin/nft', '-j', 'list', 'ruleset'])
        self.assertEqual(reader.call_args_list[2].args[0], [
            '/usr/sbin/ip', '-j', '-4', 'route', 'get', '192.0.2.10', 'from',
            '192.168.1.20', 'oif', 'nic0', 'mark', '9123', 'uid', str(os.getuid())])


class EgressIdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.key = Identity(Path(self.directory.name)/'device.ed25519')
        self.uid = os.getuid()
        self.config = {'uid': self.uid, 'device_key': self.key.public, 'server_ip': '192.0.2.10'}
        self.policy = Mock()
        self.policy.select.return_value = 9123
        self.helper = Helper(self.config, self.policy, wall=lambda: 1000, clock=lambda: 100)

    def request(self, **changes):
        value = {'version': 1, 'nic': 'nic0', 'host': '192.168.1.20', 'kind': 'tcp',
                 'destination': ['192.0.2.10', 32117], 'inode': 42, 'nonce': '1'*32, 'timestamp': 1000}
        value.update(changes)
        value['proof'] = self.key.key.sign(payload(value)).hex()
        return value

    def stream(self, **changes):
        value = Mock(family=socket.AF_INET)
        state = {'mark': 0, 'nic': b'nic0\0', 'type': socket.SOCK_STREAM, 'listen': 0}
        state.update(changes)
        def get(_level, option, *_args):
            return state[{socket.SO_MARK: 'mark', socket.SO_BINDTODEVICE: 'nic',
                          socket.SO_TYPE: 'type', socket.SO_ACCEPTCONN: 'listen'}[option]]
        def set_mark(level, option, raw):
            import struct
            self.assertEqual((level, option), (socket.SOL_SOCKET, socket.SO_MARK))
            state['mark'] = struct.unpack('=I', raw)[0]
        value.getsockopt.side_effect = get
        value.setsockopt.side_effect = set_mark
        value.getsockname.return_value = ('192.168.1.20', 43210)
        value.getpeername.side_effect = OSError(errno.ENOTCONN, 'not connected')
        return value

    def prepare(self, value, stream, **info):
        attrs = {'st_mode': stat.S_IFSOCK | 0o600, 'st_uid': self.uid, 'st_ino': 42, **info}
        with patch('egress_helper.os.fstat', return_value=SimpleNamespace(**attrs)):
            return self.helper.prepare(value, self.uid, stream)

    def test_valid_proof_replay_and_other_uid(self):
        value = self.request()
        with self.assertRaises(ValueError):
            self.helper.authorize(value, self.uid + 1)
        self.helper.authorize(value, self.uid)
        with self.assertRaises(ValueError):
            self.helper.authorize(value, self.uid)

    def test_signature_covers_socket_nic_source_destination(self):
        for field, other in [('inode', 43), ('nic', 'other0'), ('host', '192.168.1.21'),
                             ('destination', ['192.0.2.11', 32117]), ('kind', 'udp')]:
            value = self.request()
            value[field] = other
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.helper.authorize(value, self.uid)

    def test_stale_future_invalid_fields_and_destinations_rejected(self):
        for changes in ({'timestamp': 969}, {'timestamp': 1031}, {'inode': True}, {'version': True},
                        {'nic': '../evil'}, {'nonce': 'x'}, {'destination': ['127.0.0.1', 80]},
                        {'destination': ['192.0.2.10', True]}, {'unexpected': 1},
                        {'kind': 'udp', 'destination': ['192.0.2.10', 3478]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.helper.authorize(self.request(**changes), self.uid)

    def test_only_original_tcp_socket_mark_changes(self):
        stream = self.stream()
        self.assertEqual(self.prepare(self.request(), stream), 9123)
        self.policy.select.assert_called_once_with('nic0', '192.168.1.20', '192.0.2.10')
        stream.setsockopt.assert_called_once()
        stream.connect.assert_not_called()
        stream.bind.assert_not_called()

    def test_udp_preparation_without_connect(self):
        stream = self.stream(type=socket.SOCK_DGRAM)
        self.assertEqual(self.prepare(self.request(kind='udp', destination=None), stream), 9123)
        stream.connect.assert_not_called()

    def test_zero_mark_does_not_change_socket(self):
        self.policy.select.return_value = 0
        stream = self.stream()
        self.assertEqual(self.prepare(self.request(), stream), 0)
        stream.setsockopt.assert_not_called()

    def test_already_marked_listener_unbound_and_wrong_socket_type_rejected(self):
        for changes in ({'mark': 42}, {'listen': 1}, {'nic': b''}, {'nic': b'tun0\0'},
                        {'type': socket.SOCK_RAW}):
            stream = self.stream(**changes)
            self.helper.nonces.clear()
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.prepare(self.request(), stream)
            stream.setsockopt.assert_not_called()

    def test_foreign_fd_source_connected_and_policy_failure_rejected(self):
        for info in ({'st_uid': self.uid+1}, {'st_ino': 43}, {'st_mode': stat.S_IFREG}):
            self.helper.nonces.clear()
            stream = self.stream()
            with self.assertRaises(ValueError):
                self.prepare(self.request(), stream, **info)
            stream.setsockopt.assert_not_called()
        for alteration in ('source', 'connected', 'policy'):
            self.helper.nonces.clear()
            stream = self.stream()
            if alteration == 'source':
                stream.getsockname.return_value = ('10.0.0.1', 43210)
            elif alteration == 'connected':
                stream.getpeername.side_effect = None
                stream.getpeername.return_value = ('192.0.2.10', 443)
            else:
                self.policy.select.side_effect = ValueError('no physical path')
            with self.assertRaises(ValueError):
                self.prepare(self.request(), stream)
            stream.setsockopt.assert_not_called()

    def test_rate_limit_is_bounded(self):
        for number in range(32):
            self.helper.authorize(self.request(nonce=f'{number:032x}'), self.uid)
        with self.assertRaises(ValueError):
            self.helper.authorize(self.request(nonce=f'{32:032x}'), self.uid)


class DescriptorTests(unittest.TestCase):
    def test_receives_only_one_fd_and_closes_extra_descriptors(self):
        for count in (0, 1, 2):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with left, right, socket.socket() as original:
                rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [original.fileno()]*count))] if count else []
                left.sendmsg([b'{}'], rights)
                if count == 1:
                    data, duplicate = receive_descriptor(right)
                    try:
                        self.assertEqual(data, b'{}')
                        self.assertFalse(os.get_inheritable(duplicate))
                        self.assertEqual(os.fstat(duplicate).st_ino, os.fstat(original.fileno()).st_ino)
                    finally:
                        os.close(duplicate)
                else:
                    before = len(os.listdir('/proc/self/fd'))
                    with self.assertRaises(ValueError):
                        receive_descriptor(right)
                    self.assertEqual(len(os.listdir('/proc/self/fd')), before)

    def test_oversized_message_rejected_without_leaking_fd(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right, socket.socket() as original:
            left.sendmsg([b'x'*4096], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [original.fileno()]))])
            before = len(os.listdir('/proc/self/fd'))
            with self.assertRaises(ValueError):
                receive_descriptor(right)
            self.assertEqual(len(os.listdir('/proc/self/fd')), before)


class ClientEgressTests(unittest.TestCase):
    def test_missing_required_helper_never_falls_back(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            client = OwnSocketEgress(state)
            with patch('egress.socket_path', return_value=state/'absent.sock'):
                client.prepare(Mock(), {}, 'udp', None)
                (state/'egress-required.json').touch()
                with self.assertRaises(OSError):
                    client.prepare(Mock(), {}, 'udp', None)

    def test_helper_runs_after_binds_and_before_any_network_traffic(self):
        transport = PhysicalTransport.__new__(PhysicalTransport)
        transport.interface = {'name': 'nic0', 'host': '192.168.1.20'}
        stream = Mock()
        stream.getsockopt.return_value = b'nic0\0'
        transport.egress = Mock()
        def prepare(*_args):
            stream.bind.assert_called_once_with(('192.168.1.20', 0))
            stream.connect.assert_not_called()
        transport.egress.prepare.side_effect = prepare
        with patch('transport.socket.socket', return_value=stream) as create:
            self.assertIs(transport.socket('tcp', ('192.0.2.10', 443)), stream)
            create.assert_called_once()
        stream.connect.assert_called_once_with(('192.0.2.10', 443))

    def test_helper_failure_closes_socket_without_retry_or_connect(self):
        transport = PhysicalTransport.__new__(PhysicalTransport)
        transport.interface = {'name': 'nic0', 'host': '192.168.1.20'}
        transport.egress = Mock()
        transport.egress.prepare.side_effect = OSError('policy unavailable')
        stream = Mock()
        stream.getsockopt.return_value = b'nic0\0'
        with patch('transport.socket.socket', return_value=stream) as create:
            with self.assertRaises(OSError):
                transport.socket('tcp', ('192.0.2.10', 443))
            create.assert_called_once()
        stream.close.assert_called_once()
        stream.connect.assert_not_called()


class InstallerTests(unittest.TestCase):
    def copy(self, source, destination):
        fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
        try:
            copy_owned_tree(fd, destination, os.getuid())
        finally:
            os.close(fd)

    def test_copy_allows_only_bundled_relative_library_aliases(self):
        with tempfile.TemporaryDirectory() as directory:
            source, destination = Path(directory)/'source', Path(directory)/'dest'
            (source/'lib').mkdir(parents=True)
            (source/'lib').chmod(0o755)
            destination.mkdir()
            (source/'lib/test.so').write_bytes(b'bundled library')
            (source/'lib/test.so').chmod(0o644)
            (source/'alias.so').symlink_to('lib/test.so')
            self.copy(source, destination)
            self.assertEqual((destination/'alias.so').read_bytes(), b'bundled library')
            self.assertTrue((destination/'alias.so').is_symlink())

    def test_copy_rejects_external_dangling_and_parent_symlinks(self):
        for link in ('/etc/passwd', '../external', 'missing', 'lib'):
            with self.subTest(link=link), tempfile.TemporaryDirectory() as directory:
                source, destination = Path(directory)/'source', Path(directory)/'dest'
                (source/'lib').mkdir(parents=True)
                destination.mkdir()
                (source/'alias').symlink_to(link)
                with self.assertRaises((ValueError, OSError)):
                    self.copy(source, destination)

    def test_service_is_scoped_and_does_not_modify_network_policy(self):
        text = unit_text('/opt/remote-link-egress/agent', '/etc/remote-link-egress/1000.json')
        self.assertIn('NoNewPrivileges=yes', text)
        self.assertIn('CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN', text)
        self.assertIn('ProtectSystem=strict', text)
        self.assertIn('--egress-helper', text)
        for forbidden in ('iptables', 'nft ', 'ip route', 'ip rule', 'setcap', 'frpc', 'mihomo'):
            self.assertNotIn(forbidden, text)


if __name__ == '__main__':
    unittest.main()
