"""No listeners/containers/remote hosts: identity, flow control and route policy."""
import asyncio
import ipaddress
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from identity import Identity, PeerPins, networks, destination, verify_description
from p2p import Bridge, CHUNK, WINDOW, MAX_WINDOW, control, stun_binding
from fixtures import SDP


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="remote-link-key-unit-")
        self.path = Path(self.directory.name)
        self.device = Identity(self.path / "device.key")

    def tearDown(self):
        self.directory.cleanup()

    def test_private_identity_stays_local_persistent_and_not_replaceable(self):
        self.assertEqual((self.path / "device.key").stat().st_mode & 0o777, 0o600)
        self.assertEqual(Identity(self.path / "device.key").public, self.device.public)
        (self.path / "link").symlink_to(self.path / "device.key")
        with self.assertRaises(ValueError):
            Identity(self.path / "link")
        (self.path / "device.key").chmod(0o644)
        with self.assertRaises(ValueError):
            Identity(self.path / "device.key")

    def test_signed_sdp_cannot_change_key_role_lease_or_dtls_fingerprint(self):
        lease = "a" * 64
        message = self.device.sign(lease, "offer", SDP)
        verify_description(message, self.device.public, lease, "offer")
        for changed, key, grant, kind in [({**message, "sdp": SDP.replace("AB:", "AC:")}, self.device.public, lease, "offer"),
                                        (message, Identity(self.path / "other.key").public, lease, "offer"),
                                        (message, self.device.public, "b" * 64, "offer"),
                                        (message, self.device.public, lease, "answer")]:
            with self.assertRaises(ValueError):
                verify_description(changed, key, grant, kind)

    def test_relay_tcp_bad_addresses_and_unbounded_sdp_are_refused(self):
        for sdp in [SDP.replace("typ host", "typ relay"), SDP.replace(" udp ", " tcp "),
                    SDP.replace("172.20.0.12", "127.0.0.1"), SDP.replace("45678", "22"),
                    SDP + "a" * 12000, SDP.replace("m=application", "m=video")]:
            with self.assertRaises(ValueError):
                self.device.sign("a" * 64, "offer", sdp)

    def test_peer_key_pins_survive_restart_and_refuse_silent_rotation(self):
        path = self.path / "peers.json"
        PeerPins(path).check("123456789", self.device.public)
        pins = PeerPins(path)
        pins.check("123456789", self.device.public)
        with self.assertRaises(ValueError):
            pins.check("123456789", Identity(self.path / "other.key").public)
        self.assertNotIn("signature", path.read_text())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_old_twelve_digit_pin_is_kept_when_public_id_is_shortened(self):
        path = self.path / "legacy-peers.json"
        path.write_text(json.dumps({"123456789012": self.device.public}))
        pins = PeerPins(path)
        pins.check("123456789", self.device.public)
        with self.assertRaises(ValueError):
            pins.check("123456789", Identity(self.path / "other.key").public)


class RoutingTests(unittest.TestCase):
    def test_desktop_clipboard_is_bounded_text_in_the_local_p2p_viewer(self):
        from remote import desktop_viewer_command, Denied
        argv = desktop_viewer_command(12345)
        for option in ("-SendClipboard=1", "-AcceptClipboard=1", "-SendPrimary=0",
                       "-SetPrimary=0", "-MaxCutText=262144"):
            self.assertIn(option, argv)
        self.assertEqual(argv[-1], "127.0.0.1::12345")
        for bad in (22, True, "12345", 70000):
            with self.assertRaises(Denied):
                desktop_viewer_command(bad)

    def test_networks_are_bounded_canonical_private_and_never_default_route(self):
        self.assertEqual(networks(["192.168.10.0/24"] * 2), ["192.168.10.0/24"])
        for values in [["0.0.0.0/0"], ["8.8.8.0/24"], ["127.0.0.0/24"], ["10.0.0.0/8"],
                       ["192.168.10.55/24"], ["::/0"], ["192.168.0.0/24"] * 17, "not-a-list"]:
            with self.assertRaises(ValueError):
                networks(values)

    def test_lan_destination_cannot_escape_grant_or_reach_control_network(self):
        self.assertEqual(destination("192.168.10.55", 8091, ["192.168.10.0/24"]), ("192.168.10.55", 8091))
        for host, port in [("192.168.11.55", 22), ("8.8.8.8", 80), ("localhost", 22), ("192.168.10.55", True)]:
            with self.assertRaises(ValueError):
                destination(host, port, ["192.168.10.0/24"])
        with self.assertRaises(ValueError):
            destination("172.20.0.2", 32118, ["172.20.0.0/16"], [ipaddress.ip_network("172.20.0.0/16")])

    def test_local_adapter_preserves_response_after_request_fin(self):
        from remote import bridge_tcp
        source, left = socket.socketpair()
        right, target = socket.socketpair()
        source.settimeout(3)
        target.settimeout(3)
        stopped = threading.Event()
        payload = b"half-close response" * 50000
        errors = []
        def service():
            try:
                request = bytearray()
                while data := target.recv(CHUNK):
                    request.extend(data)
                self.assertEqual(request, b"request")
                target.sendall(payload)
                target.shutdown(socket.SHUT_WR)
            except Exception as error:
                errors.append(error)
        adapter = threading.Thread(target=bridge_tcp, args=(left, right, stopped), daemon=True)
        worker = threading.Thread(target=service, daemon=True)
        adapter.start()
        worker.start()
        try:
            source.sendall(b"request")
            source.shutdown(socket.SHUT_WR)
            response = bytearray()
            while data := source.recv(CHUNK):
                response.extend(data)
            self.assertEqual(response, payload)
            worker.join(3)
            adapter.join(3)
            self.assertFalse(worker.is_alive() or adapter.is_alive())
            self.assertEqual(errors, [])
        finally:
            stopped.set()
            for sock in (source, left, right, target):
                sock.close()


class FakeChannel:
    def __init__(self):
        self.readyState, self.bufferedAmount = "open", 0
        self.handlers, self.sent, self.peer = {}, [], None

    def on(self, event):
        def decorate(handler):
            self.handlers[event] = handler
            return handler
        return decorate

    def send(self, value):
        self.sent.append(value)
        if self.peer and self.peer.readyState == "open":
            asyncio.get_running_loop().call_soon(self.peer.handlers["message"], value)

    def close(self):
        if self.readyState != "open":
            return
        self.readyState = "closed"
        if self.peer:
            asyncio.get_running_loop().call_soon(self.peer.close)
        if "close" in self.handlers:
            self.handlers["close"]()


class ChannelTests(unittest.IsolatedAsyncioTestCase):
    def bridge(self):
        link = SimpleNamespace(sent=0, received=0, bridges=set())
        channel = FakeChannel()
        bridge = Bridge(link, channel, outgoing=True)
        link.bridges.add(bridge)
        bridge.credit = WINDOW
        bridge.ready.set()
        return bridge, channel

    async def test_unexpected_messages_over_credit_and_after_eof_fail_closed(self):
        for message in [b"x" * (CHUNK + 1), json.dumps({"op": "credit", "bytes": True}),
                        json.dumps({"op": "credit", "bytes": 1}), "[]", "x" * 1025]:
            bridge, channel = self.bridge()
            channel.handlers["message"](message)
            self.assertTrue(bridge.closed)
        bridge, channel = self.bridge()
        channel.handlers["message"](json.dumps({"op": "eof"}))
        channel.handlers["message"](b"late bytes")
        self.assertTrue(bridge.closed)

    async def test_small_frames_are_bounded_by_bytes_not_full_chunk_count(self):
        bridge, channel = self.bridge()
        for _ in range(1000):
            channel.handlers["message"](b"x")
        self.assertFalse(bridge.closed)
        self.assertEqual(bridge.receive_credit, WINDOW - 1000)
        self.assertEqual(bridge.queue.qsize(), 1000)
        bridge.close()

    async def test_window_negotiation_supports_upgraded_and_legacy_peers_and_rejects_oversize(self):
        # Upgraded peer agrees on MAX_WINDOW while retaining credit == WINDOW wire compat.
        link = SimpleNamespace(sent=0, received=0, bridges=set())
        channel = FakeChannel()
        bridge = Bridge(link, channel, outgoing=True)
        link.bridges.add(bridge)
        channel.handlers["message"](json.dumps({"op": "ready", "credit": WINDOW, "window": MAX_WINDOW}))
        self.assertFalse(bridge.closed)
        self.assertEqual((bridge.credit, bridge.receive_credit, bridge.send_window),
                         (MAX_WINDOW, MAX_WINDOW, MAX_WINDOW))
        bridge.close()

        # Legacy peer without "window" field stays on legacy WINDOW.
        channel = FakeChannel()
        bridge = Bridge(link, channel, outgoing=True)
        link.bridges.add(bridge)
        channel.handlers["message"](json.dumps({"op": "ready", "credit": WINDOW}))
        self.assertFalse(bridge.closed)
        self.assertEqual((bridge.credit, bridge.receive_credit, bridge.send_window),
                         (WINDOW, WINDOW, WINDOW))
        bridge.close()

        # Out-of-range or malformed window values fail closed.
        for bad in (WINDOW - 1, MAX_WINDOW + 1, True, "1048576"):
            channel = FakeChannel()
            bridge = Bridge(link, channel, outgoing=True)
            link.bridges.add(bridge)
            channel.handlers["message"](json.dumps({"op": "ready", "credit": WINDOW, "window": bad}))
            self.assertTrue(bridge.closed)

    async def test_tcp_half_close_keeps_response_and_credit_flow_without_truncation(self):
        # Unix socket pairs, not TCP listeners or a real P2P integration test.
        source, back_source = socket.socketpair()
        target, back_target = socket.socketpair()
        source.setblocking(False)
        target.setblocking(False)
        bridges = [self.bridge(), self.bridge()]
        bridges[0][1].peer, bridges[1][1].peer = bridges[1][1], bridges[0][1]
        try:
            for (bridge, _), sock in zip(bridges, [back_source, back_target]):
                sock.setblocking(False)
                bridge.reader, bridge.writer = await asyncio.open_connection(sock=sock)
                bridge.spawn(bridge.read_tcp())
                bridge.spawn(bridge.write_tcp())
            loop = asyncio.get_running_loop()
            request = b"request-body" * 70000
            response = b"response-body" * 90000
            async def receive_all(sock):
                result = bytearray()
                while data := await loop.sock_recv(sock, CHUNK):
                    result.extend(data)
                return bytes(result)
            async def server_side():
                self.assertEqual(await receive_all(target), request)
                await loop.sock_sendall(target, response)
                target.shutdown(socket.SHUT_WR)
            async def client_side():
                await loop.sock_sendall(source, request)
                source.shutdown(socket.SHUT_WR)
                self.assertEqual(await receive_all(source), response)
            await asyncio.wait_for(asyncio.gather(server_side(), client_side()), 5)
            await asyncio.sleep(0.02)
            self.assertTrue(all(bridge.closed for bridge, _ in bridges))
            self.assertEqual(bridges[0][0].link.sent, len(request))
            self.assertEqual(bridges[1][0].link.sent, len(response))
        finally:
            for bridge, _ in bridges:
                bridge.close()
                if bridge.writer:
                    await bridge.writer.wait_closed()
            for sock in [source, target, back_source, back_target]:
                sock.close()

    async def test_pinned_aiortc_generates_compatible_sdp_without_gathering_sockets(self):
        from aiortc import RTCPeerConnection, RTCConfiguration
        with tempfile.TemporaryDirectory() as directory:
            identity = Identity(Path(directory) / "key")
            pc = RTCPeerConnection(RTCConfiguration(iceServers=[]))
            try:
                pc.createDataChannel("unit")
                # createOffer does not gather. No setLocalDescription/network.
                offer = await pc.createOffer()
                sdp = offer.sdp + "a=candidate:unit 1 udp 1234 172.20.0.12 45678 typ host\r\n"
                verify_description(identity.sign("a" * 64, "offer", sdp), identity.public, "a" * 64, "offer")
                self.assertTrue(hasattr(pc.sctp.transport.transport._connection, "_nominated"))
            finally:
                await pc.close()


class StunTests(unittest.TestCase):
    def test_binding_only_reply_matches_transaction_and_address(self):
        from aioice import stun
        request = stun.Message(stun.Method.BINDING, stun.Class.REQUEST)
        reply = stun.parse_message(stun_binding(bytes(request), ("198.51.100.165", 45678)))
        self.assertEqual(reply.transaction_id, request.transaction_id)
        self.assertEqual(reply.attributes["XOR-MAPPED-ADDRESS"], ("198.51.100.165", 45678))
        self.assertEqual(reply.message_class, stun.Class.RESPONSE)
        for value in [b"", b"a" * 513, bytes(reply)]:
            self.assertIsNone(stun_binding(value, ("172.20.0.2", 12345)))

    def test_control_requires_bounded_json_object(self):
        self.assertEqual(control('{"op":"ready"}'), {"op": "ready"})
        for value in [b"bytes", "[]", "{}" + " " * 1024]:
            with self.assertRaises(ValueError):
                control(value)


class ResilienceTests(unittest.TestCase):
    def test_priority_marker_jumps_ahead_of_bulk_video_while_keeping_marker_fifo(self):
        from collections import deque
        from p2p import Link

        marker = SimpleNamespace(label="rl-ready")
        video = SimpleNamespace(label="rl-tcp-1")
        queue = deque([(video, 53, b"frame1"), (video, 53, b"frame2")])

        def send(text):
            queue.append((marker, 51, text.encode("utf8")))

        marker.send = send
        link = object.__new__(Link)
        link.marker = marker
        link.pc = SimpleNamespace(sctp=SimpleNamespace(_data_channel_queue=queue))

        link._send_priority_marker('{"op":"ping","n":1}')
        link._send_priority_marker('{"op":"ping","n":2}')
        self.assertEqual(
            [(ch.label, data) for ch, _, data in queue],
            [
                ("rl-ready", b'{"op":"ping","n":1}'),
                ("rl-ready", b'{"op":"ping","n":2}'),
                ("rl-tcp-1", b"frame1"),
                ("rl-tcp-1", b"frame2"),
            ],
        )

    def test_nat_rebind_guard_updates_same_ip_port_and_rejects_other_ip_or_relay(self):
        from p2p import Link

        proto = object()
        other_proto = object()
        cand = SimpleNamespace(host="203.0.113.42", port=2434, type="srflx")
        pair = SimpleNamespace(protocol=proto, remote_candidate=cand)
        calls = []

        def orig_check(msg, addr, p):
            calls.append((addr, p))

        conn = SimpleNamespace(_nominated={1: pair}, check_incoming=orig_check)
        link = object.__new__(Link)
        link.closed = False
        link.nat_rebinds = 0
        link._nat_guard_installed = False
        link.pc = SimpleNamespace(
            sctp=SimpleNamespace(
                transport=SimpleNamespace(transport=SimpleNamespace(_connection=conn))
            )
        )
        link._install_nat_rebind_guard()

        # Different IP must never be adopted.
        conn.check_incoming("m", ("198.51.100.9", 5555), proto)
        self.assertEqual(cand.port, 2434)
        self.assertEqual(link.nat_rebinds, 0)

        # Different protocol must never be adopted.
        conn.check_incoming("m", ("203.0.113.42", 5555), other_proto)
        self.assertEqual(cand.port, 2434)
        self.assertEqual(link.nat_rebinds, 0)

        # Authenticated STUN from remapped port on the exact same peer IP is adopted.
        conn.check_incoming("m", ("203.0.113.42", 5555), proto)
        self.assertEqual(cand.port, 5555)
        self.assertEqual(link.nat_rebinds, 1)

        # Relay pairs are never updated.
        cand.type = "relay"
        conn.check_incoming("m", ("203.0.113.42", 6666), proto)
        self.assertEqual(cand.port, 5555)
        self.assertEqual(link.nat_rebinds, 1)
        self.assertEqual(len(calls), 4)

    def test_desktop_cwnd_guard_caps_desktop_bursts_and_leaves_lan_uncapped(self):
        from p2p import Link, DESKTOP_MAX_CWND, DESKTOP_CONGESTED_CWND

        async def run():
            transmitted = []
            flushed = []

            async def orig_transmit():
                transmitted.append(sctp._cwnd)

            async def fake_flush():
                flushed.append(True)
                sctp._data_channel_queue.clear()

            sctp = SimpleNamespace(
                _cwnd=160000,
                _srtt=0.010,
                _flight_size=0,
                _outbound_queue=[],
                _data_channel_queue=[("ch", 53, b"x")],
                _data_channel_flush=fake_flush,
                _transmit=orig_transmit,
            )
            link = object.__new__(Link)
            link.mode = "desktop"
            link.closed = False
            link._cwnd_guard_installed = False
            link._min_rtt_ms = None
            link.heartbeat = SimpleNamespace(last_rtt_ms=10.0)
            link.pc = SimpleNamespace(sctp=sctp)
            link._install_desktop_cwnd_guard()

            # Normal 10ms RTT clamps cwnd to DESKTOP_MAX_CWND (96 KiB) and refills drained queue.
            await sctp._transmit()
            await asyncio.sleep(0)
            self.assertEqual(transmitted[-1], DESKTOP_MAX_CWND)
            self.assertEqual(len(flushed), 1)

            # Idle heartbeat spike (flight_size == 0) must NOT over-throttle cwnd.
            sctp._cwnd = 120000
            link.heartbeat.last_rtt_ms = 220.0
            await sctp._transmit()
            self.assertEqual(transmitted[-1], DESKTOP_MAX_CWND)

            # Real queueing congestion (SRTT > 100ms and > 3x baseline) tightens to DESKTOP_CONGESTED_CWND.
            sctp._cwnd = 120000
            sctp._srtt = 0.150
            await sctp._transmit()
            self.assertEqual(transmitted[-1], DESKTOP_CONGESTED_CWND)

            # High baseline WAN (120ms) keeps DESKTOP_MAX_CWND unless RTT inflates > 3x baseline.
            wan_transmitted = []

            async def orig_wan_transmit():
                wan_transmitted.append(wan_sctp._cwnd)

            wan_sctp = SimpleNamespace(_cwnd=160000, _srtt=0.120, _flight_size=0, _transmit=orig_wan_transmit)
            wan_link = object.__new__(Link)
            wan_link.mode = "desktop-view"
            wan_link._cwnd_guard_installed = False
            wan_link._min_rtt_ms = None
            wan_link.heartbeat = SimpleNamespace(last_rtt_ms=120.0)
            wan_link.pc = SimpleNamespace(sctp=wan_sctp)
            wan_link._install_desktop_cwnd_guard()
            await wan_sctp._transmit()
            self.assertEqual(wan_transmitted[-1], DESKTOP_MAX_CWND)
            wan_sctp._cwnd = 160000
            wan_sctp._srtt = 0.400
            await wan_sctp._transmit()
            self.assertEqual(wan_transmitted[-1], DESKTOP_CONGESTED_CWND)

            # Bulk LAN link is never wrapped or capped.
            lan_sctp = SimpleNamespace(_cwnd=200000, _srtt=0.010, _transmit=orig_transmit)
            lan_link = object.__new__(Link)
            lan_link.mode = "lan"
            lan_link._cwnd_guard_installed = False
            lan_link._min_rtt_ms = None
            lan_link.heartbeat = SimpleNamespace(last_rtt_ms=10.0)
            lan_link.pc = SimpleNamespace(sctp=lan_sctp)
            lan_link._install_desktop_cwnd_guard()
            self.assertFalse(lan_link._cwnd_guard_installed)
            self.assertIs(lan_sctp._transmit, orig_transmit)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
