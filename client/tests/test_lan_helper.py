"""Privileged-helper policy only: never invokes iptables or opens listeners."""
import copy
import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from authorization import issue, GRANT_SECONDS
from identity import Identity
from lan_helper import Helper, Rules, proof_payload, publish_socket


class SocketPermissionsTests(unittest.TestCase):
    def test_private_mode_precedes_ownership_without_cap_fowner(self):
        events, owner = [], [0]
        server = Mock()
        server.bind.side_effect = lambda path: events.append(('bind', path))
        def chmod(path, mode):
            if owner[0] != 0:
                raise PermissionError('CAP_FOWNER is intentionally absent')
            events.append(('chmod', path, mode))
        def chown(path, uid, gid):
            owner[0] = uid
            events.append(('chown', path, uid, gid))
        path = Path('/run/remote-link-test/net-1000.sock')
        with patch('lan_helper.os.chmod', side_effect=chmod), \
                patch('lan_helper.os.chown', side_effect=chown):
            publish_socket(server, path, 1000)
        self.assertEqual(events, [('bind', str(path)), ('chmod', path, 0o600),
                                  ('chown', path, 1000, -1)])
        server.listen.assert_not_called()

    def test_unknown_owner_is_rejected_before_binding(self):
        for uid in (-1, 0, 999, True, '1000'):
            server = Mock()
            with self.assertRaises(ValueError):
                publish_socket(server, Path('/run/remote-link-test/net-1000.sock'), uid)
            server.bind.assert_not_called()


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.device = Identity(Path(self.directory.name) / 'device')
        self.authority = Identity(Path(self.directory.name) / 'authority')
        self.peer = Identity(Path(self.directory.name) / 'peer')
        self.now = 100.0
        self.config = {'uid': 1000, 'device_id': '123456789', 'device_key': self.device.public,
                       'authority': self.authority.public}
        self.source = {'id': '123456789', 'device_key': self.device.public}
        self.target = {'id': '987654321', 'device_key': self.peer.public}
        self.lease = {'mode': 'lan', 'networks': ['192.168.10.0/24'], 'epoch': 1}
        self.ticket, self.ticket_spec = None, None
        self.rules = Mock()
        self.listener = Mock(return_value=True)
        self.helper = Helper(self.config, self.rules, [ipaddress.ip_network('192.168.14.0/24'),
            ipaddress.ip_network('10.251.1.0/24')], self.listener, lambda: self.now, lambda: self.now)

    def tearDown(self):
        self.directory.cleanup()

    def call(self, op='start', **changes):
        from secrets import token_hex
        spec = repr((self.lease, self.source, self.target))
        if spec != self.ticket_spec:
            self.ticket = issue(self.authority, 'a' * 64, self.lease, self.source, self.target, lambda: self.now)
            self.ticket_spec = spec
        ticket = self.ticket
        value = {'op': op, 'authorization': ticket, 'port': 45000,
                 'timestamp': int(self.now), 'nonce': token_hex(16), **changes}
        value['proof'] = self.device.key.sign(proof_payload(value)).hex()
        return self.helper.dispatch(value, 1000, 777)

    def test_renewal_and_keepalive_do_not_execute_any_kernel_command(self):
        self.assertTrue(self.call()['active'])
        self.rules.start.assert_called_once_with(45000, ['192.168.10.0/24'])
        self.rules.reset_mock()
        self.now += 8
        self.call('renew')
        self.helper.tick()
        self.assertIsNotNone(self.helper.active)
        self.lease['epoch'] += 1
        self.now += 180
        self.call('renew')
        self.rules.start.assert_not_called()
        self.rules.stop.assert_not_called()

    def test_agent_crash_or_hard_expiry_removes_only_own_rules(self):
        self.call()
        self.now += 10
        self.helper.tick()
        self.assertIsNone(self.helper.active)
        self.rules.stop.assert_called_once()
        self.rules.reset_mock()
        self.call()
        self.helper.seen = self.now + GRANT_SECONDS
        self.now += GRANT_SECONDS
        self.helper.tick()
        self.rules.stop.assert_called_once()

    def test_other_uid_unsigned_request_and_public_or_virtual_scope_are_rejected(self):
        with self.assertRaises(ValueError):
            self.helper.dispatch({'op': 'stop'}, 1001, 1)
        with self.assertRaises(ValueError):
            self.helper.dispatch({'op': 'start'}, 1000, 1)
        for net in ['0.0.0.0/0', '8.8.8.8/32', '192.168.14.0/24', '10.251.1.0/24']:
            self.lease['networks'] = [net]
            with self.assertRaises(ValueError):
                self.call()
        self.rules.start.assert_not_called()

    def test_in_place_renewal_cannot_switch_scope_device_listener_or_lease(self):
        self.call()
        self.rules.reset_mock()
        self.lease.update(epoch=2, networks=['192.168.11.0/24'])
        with self.assertRaises(ValueError):
            self.call('renew')
        self.lease['networks'] = ['192.168.10.0/24']
        with self.assertRaises(ValueError):
            self.call('renew', port=45001)
        self.target['id'] = '111222333'
        with self.assertRaises(ValueError):
            self.call('renew')
        self.rules.start.assert_not_called()
        self.rules.stop.assert_not_called()

    def test_real_listener_ownership_and_local_proof_replay_are_required(self):
        self.listener.return_value = False
        with self.assertRaises(ValueError):
            self.call()
        value = {'op': 'status', 'nonce': 'b' * 32, 'timestamp': 100}
        value['proof'] = self.device.key.sign(proof_payload(value)).hex()
        self.helper.dispatch(value, 1000, 777)
        with self.assertRaises(ValueError):
            self.helper.dispatch(value, 1000, 777)

    def test_kernel_plan_cannot_flush_other_chains_change_routes_or_affect_other_uids(self):
        command = Mock()
        rules = Rules(self.config, command)
        rules.start(45000, ['192.168.10.0/24'])
        rules.stop()
        for call in command.call_args_list:
            args = call.args
            if args[0] in ('-F', '-X'):
                self.assertEqual(args[1], rules.chain)
            if args[0] in ('-I', '-D'):
                self.assertIn('--uid-owner', args)
                self.assertIn('1000', args)
                self.assertIn('remote-link-test:123456789', args)
            self.assertNotIn('route', args)
            self.assertNotIn('rule', args)

    def test_existing_chain_is_not_deleted_when_creation_is_rejected(self):
        command = Mock(side_effect=OSError('chain already exists'))
        with self.assertRaises(OSError):
            Rules(self.config, command).start(45000, ['192.168.10.0/24'])
        self.assertEqual(command.call_count, 1)
