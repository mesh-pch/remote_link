"""Automatic LAN policy and session cancellation, without opening sockets."""
import ipaddress
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from auto_lan import select_target, load_preference
from remote import Agent, Denied


def peer(**changes):
    return {"device_id": "123456789", "name": "unit-target", "passwordless": True, "services": True,
            "exported_networks": ["192.168.10.0/24"], **changes}


class AutoLanTests(unittest.TestCase):
    def test_no_access_configuration_is_needed_for_one_authorized_peer(self):
        self.assertEqual(select_target([peer()], [], []),
                         (("123456789", ["192.168.10.0/24"]), "connecting"))

    def test_missing_consent_empty_ranges_and_control_network_are_not_connected(self):
        for candidate in (peer(services=False), peer(exported_networks=[])):
            self.assertEqual(select_target([candidate], [], []), (None, "waiting"))
        self.assertEqual(select_target([peer()], [], [ipaddress.ip_network("192.168.10.0/24")]),
                         (None, "waiting"))

    def test_lan_does_not_require_unattended_desktop_consent(self):
        self.assertEqual(select_target([peer(passwordless=False)], [], [])[1], 'connecting')

    def test_explicit_ranges_can_only_narrow_the_shared_scope(self):
        self.assertEqual(select_target([peer()], ["192.168.10.55/32"], [])[0][1], ["192.168.10.55/32"])
        self.assertEqual(select_target([peer()], ["192.168.0.0/16"], [])[0][1], ["192.168.10.0/24"])
        self.assertEqual(select_target([peer()], ["192.168.11.0/24"], []), (None, "waiting"))
        with self.assertRaises(ValueError):
            select_target([peer()], ["0.0.0.0/0"], [])

    def test_multiple_gateways_are_not_silently_routed_to_the_wrong_device(self):
        self.assertEqual(select_target([peer(), peer(device_id="987654321")], [], []),
                         (None, "ambiguous"))

    def agent(self):
        agent = Agent.__new__(Agent)
        agent.session_lock = threading.RLock()
        agent.lan_lock = threading.RLock()
        agent.auto_token, agent.auto_generation = "unit-memory-token", 3
        agent.auto_busy, agent.auto_paused, agent.auto_next = False, False, 0
        agent.auto_state, agent.lan = "waiting", None
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        agent.state = Path(temporary.name)
        agent.lan_target_config = agent.state / 'lan-target.json'
        agent.lan_preference = agent.selected_lan_target = agent.lan_connected_target = None
        agent.auto_account_id, agent.identity = 1, '111111111'
        agent.desktop_clients = Mock()
        agent.desktop_flow = Mock()
        agent.requested_networks, agent.excluded = [], []
        agent.rpc = Mock(return_value={"peers": [peer()], 'lan_permission': True, 'account_id': 1})
        agent.connect = Mock(return_value={"ok": True})
        agent._connect_lan = Mock(return_value={"ok": True})
        agent.disconnect_lan = Mock(return_value={"ok": True})
        return agent

    def test_connection_runs_off_the_status_thread_and_requires_account_binding(self):
        agent = self.agent()
        with patch("remote.threading.Thread") as worker:
            agent.auto_tick()
            worker.return_value.start.assert_called_once()
            agent.connect.assert_not_called()
            worker.call_args.kwargs["target"]()
        agent.connect.assert_called_once_with("unit-memory-token", "123456789", "", "lan",
                                             wanted=["192.168.10.0/24"],
                                             auto_session=("unit-memory-token", 3))
        agent.auto_token = None
        agent.rpc.reset_mock()
        agent.auto_tick()
        agent.rpc.assert_not_called()

    def test_logout_account_switch_or_pause_cancels_inflight_routing(self):
        agent = self.agent()
        for session in (("old-token", 3), (agent.auto_token, 2)):
            with self.assertRaises(Denied):
                agent.connect_lan({}, session)
        agent.auto_paused = True
        with self.assertRaises(Denied):
            agent.connect_lan({}, (agent.auto_token, 3))
        agent._connect_lan.assert_not_called()
        agent.auto_paused = False
        agent.connect_lan({}, (agent.auto_token, 3))
        agent._connect_lan.assert_called_once()

    def test_explicit_pause_is_not_undone_by_polling_or_rebinding(self):
        agent = self.agent()
        agent.pause_lan()
        self.assertTrue(agent.auto_paused)
        agent.auto_tick()
        agent.rpc.assert_not_called()
        agent.bind("unit-memory-token", "unit-installation")
        self.assertTrue(agent.auto_paused)
        agent.resume_lan()
        self.assertFalse(agent.auto_paused)

    def test_failed_p2p_has_backoff_and_does_not_create_a_relay(self):
        agent = self.agent()
        agent.connect.side_effect = Denied(502, "P2P unavailable")
        with patch("remote.threading.Thread") as worker:
            agent.auto_tick()
            worker.call_args.kwargs["target"]()
        self.assertEqual(agent.auto_state, "failed")
        agent.rpc.reset_mock()
        agent.auto_tick()
        agent.rpc.assert_not_called()
        self.assertIsNone(agent.lan)

    def test_three_devices_select_exactly_one_and_never_fall_back(self):
        peers = [peer(), peer(device_id='222222222'), peer(device_id='333333333')]
        for target in peers:
            self.assertEqual(select_target(peers, [], [], target['device_id'])[0][0], target['device_id'])
        self.assertEqual(select_target(peers[1:], [], [], '123456789'), (None, 'target_offline'))
        self.assertEqual(select_target([peer(services=False)], [], [], '123456789'), (None, 'sharing_disabled'))
        self.assertEqual(select_target(peers, ['192.168.11.0/24'], [], '123456789'), (None, 'scope_unavailable'))

    def test_target_selection_is_account_scoped_private_and_only_disconnects_lan(self):
        agent = self.agent()
        agent.lan = ('existing-unit-lease', Mock(), [])
        agent.lan_connected_target = {'device_id': '333333333', 'name': 'previous'}
        agent.select_lan_target(agent.auto_token, '123456789')
        self.assertEqual(agent.auto_generation, 4)
        agent.disconnect_lan.assert_called_once()
        self.assertEqual(load_preference(agent.lan_target_config)['account_id'], 1)
        self.assertEqual(agent.lan_target_config.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(agent.auto_token, agent.lan_target_config.read_text())
        agent.desktop_clients.reset.assert_not_called()

    def test_invalid_or_foreign_selection_preserves_working_route(self):
        for target in ['111111111', '444444444', '123 456 789', '', None]:
            agent = self.agent()
            with self.assertRaises(Denied):
                agent.select_lan_target(agent.auto_token, target)
            self.assertEqual(agent.auto_generation, 3)
            agent.disconnect_lan.assert_not_called()
            self.assertFalse(agent.lan_target_config.exists())
        agent = self.agent()
        with self.assertRaises(Denied):
            agent.select_lan_target('foreign-unit-token', '123456789')
        agent.rpc.assert_not_called()
        agent.rpc.return_value['lan_permission'] = False
        with self.assertRaises(Denied):
            agent.select_lan_target(agent.auto_token, '123456789')
        agent.disconnect_lan.assert_not_called()

    def test_same_active_target_does_not_rebuild_route_or_cancel_streams(self):
        agent = self.agent()
        target = {'device_id': '123456789', 'name': 'unit-target'}
        agent.selected_lan_target = agent.lan_connected_target = target
        agent.lan = ('unit-lease', Mock(), [])
        agent.select_lan_target(agent.auto_token, target['device_id'])
        self.assertEqual(agent.auto_generation, 3)
        agent.disconnect_lan.assert_not_called()

    def test_target_write_failure_preserves_route_and_generation(self):
        agent = self.agent()
        with patch('remote.private_write', side_effect=OSError('unit-write-failure')):
            with self.assertRaises(OSError):
                agent.select_lan_target(agent.auto_token, '123456789')
        agent.disconnect_lan.assert_not_called()
        self.assertEqual(agent.auto_generation, 3)

    def test_restart_restores_only_same_account_preference_and_poll_does_not_switch(self):
        agent = self.agent()
        agent.select_lan_target(agent.auto_token, '123456789')
        saved = load_preference(agent.lan_target_config)
        agent.lan_preference = saved
        agent.auto_token = None
        agent.bind('new-unit-token', 'unit-installation')
        self.assertEqual(agent.selected_lan_target['device_id'], '123456789')
        agent.rpc.return_value['peers'] = [peer(device_id='333333333')]
        agent.auto_tick()
        agent.connect.assert_not_called()
        self.assertEqual(agent.auto_state, 'target_offline')
        agent.rpc.return_value['account_id'] = 2
        agent.bind('another-unit-token', 'unit-installation')
        self.assertEqual(agent.desktop_flow.reset.call_count, 2)
        self.assertIsNone(agent.selected_lan_target)
        self.assertEqual(saved, load_preference(agent.lan_target_config))

    def test_preference_refuses_untrusted_file_permissions_and_symlinks(self):
        agent = self.agent()
        agent.select_lan_target(agent.auto_token, '123456789')
        agent.lan_target_config.chmod(0o644)
        with self.assertRaises(ValueError):
            load_preference(agent.lan_target_config)
        path = agent.state / 'linked.json'
        path.symlink_to(agent.lan_target_config)
        with self.assertRaises(ValueError):
            load_preference(path)


if __name__ == "__main__":
    unittest.main()
