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
from p2p import Bridge, CHUNK, WINDOW, control, stun_binding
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


if __name__ == "__main__":
    unittest.main()
