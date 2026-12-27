"""Control lifetime regressions. No listeners, displays or live credentials."""
import asyncio
import json
import socket
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from lifecycle import Heartbeat, DesktopClients, HEARTBEAT_TIMEOUT, UI_TIMEOUT
from p2p import Bridge, Link, Engine, WINDOW
from remote import Agent, Denied
from remote import desktop_viewer_command
from test_p2p import FakeChannel


class HeartbeatTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.left = Heartbeat(lambda: self.now)
        self.right = Heartbeat(lambda: self.now)

    def test_authenticated_roundtrip_refreshes_but_idle_traffic_is_not_failure(self):
        for _ in range(20):
            self.now += 2
            pong = self.right.receive(self.left.ping())
            self.assertIsNone(self.left.receive(pong))
            self.assertFalse(self.left.expired())

    def test_no_reply_wrong_nonce_and_old_pong_cannot_extend_liveness(self):
        pong = self.right.receive(self.left.ping())
        self.left.receive(pong)
        self.left.ping()
        self.now += HEARTBEAT_TIMEOUT
        self.left.receive(pong)  # a previous round's valid nonce
        self.left.receive({'op': 'pong', 'nonce': '0' * 16})
        self.assertTrue(self.left.expired())

    def test_non_protocol_data_is_rejected(self):
        for value in ([], {'op': 'ping'}, {'op': 'ping', 'nonce': 'x' * 100},
                      {'op': 'ping', 'nonce': True}, {'op': 'pong', 'nonce': 'a'*16, 'payload': 'x'}):
            with self.assertRaises(ValueError):
                self.left.receive(value)

    def test_heartbeat_diagnostics_measure_real_matching_replies_not_unsolicited_pings(self):
        ping = self.left.ping()
        self.now += .125
        self.left.receive(self.right.receive(ping))
        value = self.left.snapshot()
        self.assertEqual((value['pings'], value['replies'], value['rtt_ms']), (1, 1, 125.0))
        self.assertNotIn('nonce', value)
        self.now += 5
        self.left.receive(ping)  # peer traffic is not a reply to our new challenge
        self.assertEqual(self.left.snapshot()['reply_age_seconds'], 5.0)
        self.assertEqual(self.left.snapshot()['replies'], 1)

    def test_loopback_viewer_uses_wan_compression_not_auto_raw(self):
        command = desktop_viewer_command(45000)
        for option in ('-AutoSelect=0', '-PreferredEncoding=Tight', '-CompressLevel=2', '-QualityLevel=7'):
            self.assertIn(option, command)


class DesktopClientTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.clients = DesktopClients(lambda: self.now)
        self.a, self.b = 'a' * 32, 'b' * 32

    def test_background_agent_is_not_desktop_available_before_a_logged_in_gui(self):
        self.assertFalse(self.clients.available())
        self.clients.touch(self.a)
        self.assertTrue(self.clients.available())
        self.clients.reset()
        self.assertFalse(self.clients.available())

    def test_last_gui_close_stops_availability_not_another_live_gui(self):
        self.clients.touch(self.a)
        self.clients.touch(self.b)
        self.assertFalse(self.clients.close(self.a))
        self.assertTrue(self.clients.available())
        self.assertTrue(self.clients.close(self.b))
        self.assertFalse(self.clients.available())
        with self.assertRaises(ValueError):
            self.clients.touch(self.a)  # late response must not resurrect a closed UI

    def test_abrupt_gui_death_expires_without_closing_agent_or_resetting_account(self):
        self.clients.touch(self.a)
        self.now += UI_TIMEOUT - 1
        self.assertTrue(self.clients.available())
        self.now += 1
        self.assertFalse(self.clients.available())
        self.clients.touch(self.b)
        self.assertTrue(self.clients.available())
        self.clients.reset()
        self.assertFalse(self.clients.available())

    def test_ui_ids_and_window_count_are_bounded(self):
        for value in (None, [], 'x', 'a' * 33):
            with self.assertRaises(ValueError):
                self.clients.touch(value)
        for i in range(8):
            self.clients.touch(f'{i:032x}')
        with self.assertRaises(ValueError):
            self.clients.touch('f' * 32)


class LinkTests(unittest.IsolatedAsyncioTestCase):
    def link(self, incoming=True, mode='desktop'):
        link = Link.__new__(Link)
        link.lease, link.mode = 'a' * 64, mode
        link.peer_id, link.peer_name, link.incoming = '123456789', 'unit-peer', incoming
        link.offerer = False
        link.closed, link.desktop_started, link.chat_id = False, False, None
        link.ready, link.ready_at = asyncio.Event(), 100.0
        link.clock = lambda: 100.0
        link.watchdog, link.heartbeat = None, Heartbeat(lambda: 100.0)
        link.authorization = Mock()
        link.authorization.expired.return_value = False
        link.authorization.claims = {'epoch': 2}
        link.sent, link.received, link.bridges = 0, 0, set()
        link.networks = []
        link.udp_diagnostics = Mock(return_value=[])
        link.marker = FakeChannel()
        link.pc = SimpleNamespace(connectionState='connected', close=AsyncMock(),
            sctp=SimpleNamespace(transport=SimpleNamespace(state='connected')))
        link.pair = Mock(return_value={'local': '192.168.1.2:12345', 'remote': '203.0.113.1:23456'})
        link.ready.set()
        link.engine = SimpleNamespace(links={link.lease: link}, retire=Mock(),
                                      agent=SimpleNamespace(link_closed=Mock(), desktop_clients=DesktopClients()))
        link.engine.agent.desktop_clients.touch('b' * 32)
        link.engine.agent.device_credentials = SimpleNamespace(server_now=lambda: 100.0)
        return link

    async def test_desktop_fin_closes_both_directions_instead_of_waiting_for_half_close(self):
        link = self.link()
        channel = FakeChannel()
        bridge = Bridge(link, channel, outgoing=True)
        bridge.ready.set()
        bridge.writer = Mock()
        link.bridges.add(bridge)
        link.stream_opened()
        channel.handlers['message'](json.dumps({'op': 'eof'}))
        await asyncio.sleep(0.02)
        self.assertTrue(bridge.closed)
        self.assertTrue(link.closed)
        self.assertEqual(link.engine.links, {})
        bridge.writer.close.assert_called_once()
        link.engine.agent.link_closed.assert_called_once_with(link.lease)

    async def test_peer_timeout_closes_pc_and_resources_once_and_clears_live_state_first(self):
        link = self.link()
        link.heartbeat.clock = lambda: 100.0 + HEARTBEAT_TIMEOUT
        await link.watch()
        await link.close()  # duplicate peer end + viewer reaper
        self.assertTrue(link.closed)
        link.pc.close.assert_awaited_once()
        link.engine.retire.assert_called_once_with(link.lease)
        link.engine.agent.link_closed.assert_called_once_with(link.lease)
        self.assertIn(json.dumps({'op': 'end'}), link.marker.sent)
        self.assertEqual(link.engine.agent.last_connection_close['reason'], 'peer_heartbeat_timeout')
        self.assertEqual(link.engine.agent.last_connection_close['authorization_epoch'], 2)
        self.assertNotIn('token', link.engine.agent.last_connection_close)
        self.assertEqual(link.engine.agent.close_history.snapshot()['last_by_mode']['desktop']['reason'],
                         'peer_heartbeat_timeout')

    async def test_diagnostic_snapshot_reports_grant_generation_not_secret_ticket(self):
        link = self.link(mode='ssh')
        snapshot = (await Engine.snapshot(SimpleNamespace(links={link.lease: link})))[0]
        self.assertEqual(snapshot['authorization_epoch'], 2)
        for secret in ('authorization', 'credential', 'token', 'signature', 'private_key'):
            self.assertNotIn(secret, snapshot)

    async def test_status_is_active_only_after_real_desktop_stream_and_fresh_heartbeat(self):
        link = self.link()
        engine = SimpleNamespace(links={link.lease: link})
        self.assertEqual((await Engine.desktop_sessions(engine))[0]['state'], 'connecting')
        bridge = Mock(closed=False)
        bridge.ready.is_set.return_value = True
        link.bridges.add(bridge)
        self.assertEqual((await Engine.desktop_sessions(engine))[0]['state'], 'active')
        link.heartbeat.clock = lambda: 100.0 + HEARTBEAT_TIMEOUT
        self.assertEqual((await Engine.desktop_sessions(engine))[0]['state'], 'connecting')
        link.closed = True
        self.assertEqual(await Engine.desktop_sessions(engine), [])

    async def test_directional_end_does_not_close_chat_lan_or_opposite_desktop(self):
        links = [self.link(True), self.link(False), self.link(True, 'chat'), self.link(True, 'lan')]
        for i, link in enumerate(links):
            link.lease = f'{i:064x}'
            link.close = AsyncMock()
        engine = SimpleNamespace(links={link.lease: link for link in links})
        self.assertEqual(await Engine.end_desktops(engine, 'incoming'), 1)
        links[0].close.assert_awaited_once()
        for link in links[1:]:
            link.close.assert_not_awaited()

    async def test_viewer_open_failure_is_not_reported_as_ongoing_control(self):
        link = self.link()
        link.clock = lambda: 121.0
        await link.watch()
        self.assertTrue(link.closed)
        self.assertEqual(await Engine.desktop_sessions(SimpleNamespace(links={})), [])

    async def test_ui_end_cancels_a_desktop_request_waiting_for_server_check(self):
        agent = SimpleNamespace(desktop_generation=1, rpc=Mock(return_value={'mode': 'desktop'}))
        engine = SimpleNamespace(agent=agent, retire=Mock())
        with self.assertRaises(ConnectionError):
            await Engine.start(engine, 'a' * 64, desktop_generation=0)
        engine.retire.assert_called_once_with('a' * 64)

    async def test_wizard_cancel_during_server_check_cannot_allocate_a_late_peer(self):
        cancelled = threading.Event()
        def checked(*_args, **_kwargs):
            cancelled.set()
            return {'mode': 'desktop', 'incoming': False}
        engine = SimpleNamespace(agent=SimpleNamespace(desktop_generation=0, rpc=checked), retire=Mock())
        with patch('p2p.Link') as allocate:
            with self.assertRaises(ConnectionError):
                await Engine.start(engine, 'a' * 64, cancelled=cancelled)
            allocate.assert_not_called()
        engine.retire.assert_called_once_with('a' * 64)

    async def test_preparation_cancel_retires_only_owned_lease_before_network_cleanup(self):
        engine = SimpleNamespace(retire=Mock(), close_lease=AsyncMock())
        await Engine.cancel_preparation(engine, 'a' * 64)
        engine.retire.assert_called_once_with('a' * 64)
        engine.close_lease.assert_awaited_once_with('a' * 64)

    async def test_controller_can_wait_for_offer_without_changing_stream_direction(self):
        link = self.link(incoming=False, mode='ssh')
        link.offer, link.answer = AsyncMock(), AsyncMock()
        info = {'mode': 'ssh', 'incoming': False}
        agent = SimpleNamespace(desktop_generation=0, rpc=Mock(return_value=info))
        engine = SimpleNamespace(agent=agent, links={})
        with patch('p2p.Link', return_value=link):
            self.assertEqual(await Engine.start(engine, link.lease), link.pair())
        link.offer.assert_not_awaited()
        self.assertFalse(link.incoming)

    async def test_controlled_peer_can_offer_before_a_description_exists(self):
        link = self.link(incoming=True)
        link.offerer = True
        link.offer, link.answer = AsyncMock(), AsyncMock()
        engine = SimpleNamespace(agent=SimpleNamespace(), links={}, retired={}, pending=set())
        with patch('p2p.Link', return_value=link):
            await Engine.incoming(engine, {'lease': link.lease, 'description': None})
        link.offer.assert_awaited_once()
        link.answer.assert_not_awaited()
        self.assertTrue(link.incoming)
        self.assertEqual(engine.pending, set())

    async def test_unestablished_link_never_claims_peer_heartbeat_started(self):
        link = self.link(mode='ssh')
        link.ready_at = None
        snapshot = (await Engine.snapshot(SimpleNamespace(links={link.lease: link})))[0]
        self.assertIsNone(snapshot['peer_heartbeat'])
        await link.close()
        self.assertIsNone(link.engine.agent.last_connection_close['heartbeat_age_seconds'])

    async def test_transport_close_error_still_reclaims_udp_and_application_resources(self):
        link = self.link()
        transport = Mock()
        connection = SimpleNamespace(_protocols=[SimpleNamespace(transport=transport)], close=AsyncMock())
        link.pc.sctp.transport.transport = SimpleNamespace(_connection=connection)
        link.pc.close.side_effect = OSError('close failed')
        await link.close()
        transport.close.assert_called_once()
        connection.close.assert_awaited_once()
        link.engine.agent.link_closed.assert_called_once_with(link.lease)

    async def test_repeated_viewer_disconnect_really_closes_socket_fds_and_stream_tasks(self):
        # Real AF_UNIX streams, no network listener or user's desktop. Repeat
        # to catch a viewer socket retained after successive desktop sessions.
        for _ in range(10):
            link = self.link()
            channel = FakeChannel()
            bridge = Bridge(link, channel, outgoing=True)
            front, back = socket.socketpair()
            back.setblocking(False)
            try:
                bridge.reader, bridge.writer = await asyncio.open_connection(sock=back)
                bridge.ready.set()
                bridge.credit = WINDOW
                link.bridges.add(bridge)
                link.stream_opened()
                # A real viewer exiting closes the local TCP-equivalent end.
                front.close()
                await asyncio.wait_for(bridge.read_tcp(), 1)
                await asyncio.wait_for(bridge.writer.wait_closed(), 1)
                for _attempt in range(100):
                    if link.engine.agent.link_closed.called:
                        break
                    await asyncio.sleep(0.01)
                self.assertTrue(link.closed)
                self.assertTrue(bridge.closed)
                self.assertEqual(back.fileno(), -1)
                self.assertFalse(link.bridges)
                self.assertFalse(bridge.tasks)
                link.engine.agent.link_closed.assert_called_once_with(link.lease)
            finally:
                front.close()
                back.close()
                await link.close()


class AgentCleanupTests(unittest.TestCase):
    def agent(self):
        agent = Agent.__new__(Agent)
        agent.auto_token = 'unit-account-token'
        agent.session_lock, agent.proxy_lock, agent.lan_lock = (threading.RLock() for _ in range(3))
        agent.desktop_clients = DesktopClients()
        agent.desktop_generation = 0
        agent.p2p = Mock()
        agent.grants, agent.lease_proxies, agent.lease_apps = {}, {}, {}
        agent.proxies, agent.apps, agent.lan = [], [], None
        return agent

    def test_local_end_requires_current_account_but_does_not_require_live_server(self):
        agent = self.agent()
        agent.rpc = Mock(side_effect=OSError('server offline'))
        agent.p2p.run.return_value = 1
        # No coroutine is allowed to leak from this non-network mock.
        agent.p2p.end_desktops.return_value = 'unit-close-job'
        for token in (None, 'other-account'):
            with self.assertRaises(Denied):
                agent.end_desktops(token, 'incoming')
        self.assertEqual(agent.end_desktops(agent.auto_token, 'incoming')['ended'], 1)
        agent.rpc.assert_not_called()
        with self.assertRaises(Denied):
            agent.end_desktops(agent.auto_token, 'all', '../../another-session')

    def test_closing_main_window_ends_outgoing_only_preserving_unattended_incoming(self):
        from p2p import incoming_desktop_ready
        agent = self.agent()
        cid = 'c' * 32
        agent.desktop_clients.touch(cid)
        agent.desktop_available = lambda: True
        agent.p2p.end_desktops.return_value = 'unit-outgoing-close'
        agent.desktop_client_close(agent.auto_token, cid)
        agent.p2p.end_desktops.assert_called_once_with('outgoing')
        self.assertFalse(agent.desktop_clients.available())
        self.assertTrue(incoming_desktop_ready(agent))
        agent.auto_token = None
        self.assertFalse(incoming_desktop_ready(agent))

    def test_resource_lists_sockets_viewer_and_grants_are_reclaimed_idempotently(self):
        agent = self.agent()
        stream, process, server = Mock(), Mock(), Mock()
        process.poll.return_value = None
        server.connections_lock, server.connections = threading.Lock(), {stream}
        agent.grants['handle'] = {'lease': 'lease'}
        agent.lease_proxies['lease'] = {None: server}
        agent.lease_apps['lease'] = process
        agent.proxies.append(server)
        agent.apps.append(process)
        agent.link_closed('lease')
        agent.link_closed('lease')
        self.assertEqual((agent.grants, agent.lease_proxies, agent.lease_apps), ({}, {}, {}))
        self.assertEqual((agent.proxies, agent.apps), ([], []))
        stream.close.assert_called_once()
        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=2)
        server.shutdown.assert_called_once()

    def test_real_child_process_and_connected_socket_are_reaped_not_only_removed_from_status(self):
        agent = self.agent()
        front, back = socket.socketpair()
        process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server = Mock(connections={front}, connections_lock=threading.Lock())
        agent.lease_proxies['lease'] = {None: server}
        agent.lease_apps['lease'] = process
        agent.apps.append(process)
        agent.proxies.append(server)
        try:
            agent.link_closed('lease')
            agent.link_closed('lease')
            self.assertIsNotNone(process.poll())
            self.assertEqual(front.fileno(), -1)
            back.settimeout(1)
            self.assertEqual(back.recv(1), b'')
            self.assertEqual((agent.apps, agent.proxies), ([], []))
        finally:
            front.close()
            back.close()
            if process.poll() is None:
                process.kill()
            process.wait(timeout=2)

    def test_native_summary_retains_only_its_window_not_the_control_channel(self):
        agent = self.agent()
        front, back = socket.socketpair()
        process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        process._remote_link_native_viewer = True
        server = Mock(connections={front}, connections_lock=threading.Lock())
        agent.grants['handle'] = {'lease': 'lease'}
        agent.lease_proxies['lease'] = {None: server}
        agent.lease_apps['lease'] = process
        agent.proxies.append(server)
        agent.apps.append(process)
        try:
            agent.link_closed('lease')
            agent.link_closed('lease')
            self.assertEqual((agent.grants, agent.lease_proxies, agent.lease_apps), ({}, {}, {}))
            self.assertEqual(agent.proxies, [])
            self.assertIsNone(process.poll(), 'a disconnected native summary is not a control session')
            self.assertEqual(agent.apps, [process], 'only the identified native window can reconnect')
            self.assertEqual(front.fileno(), -1)
            back.settimeout(1)
            self.assertEqual(back.recv(1), b'')
            server.shutdown.assert_called_once()
        finally:
            front.close()
            back.close()
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=2)

    def test_native_summary_lifetime_is_bounded_and_reaper_removes_window(self):
        from unittest.mock import patch
        agent = self.agent()
        process = Mock()
        process._remote_link_native_viewer = True
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired('synthetic-own-viewer', 35), 0]
        agent.apps.append(process)
        agent.lease_apps['lease'] = process
        # Execute this isolated cleanup worker synchronously, without sleeping
        # or replacing any real process on a developer desktop.
        with patch('remote.threading.Thread') as thread:
            thread.side_effect = lambda *, target, **_kwargs: Mock(start=target)
            agent.link_closed('lease')
        self.assertEqual(process.wait.call_args_list[0].kwargs, {'timeout': 35})
        process.terminate.assert_called_once()
        self.assertEqual(agent.apps, [])


if __name__ == '__main__':
    unittest.main()
