"""ICE/STUN + DTLS/SCTP data channels. No TURN, no server data fallback.

Only clients instantiate Engine. Broker carries signed SDP, never RFB/SSH/HTTP.
Each authorized TCP connection uses an ordered, reliable data channel with
bounded credit/backpressure. Lab host-candidate success is not a NAT test.
"""
import asyncio
import concurrent.futures
import contextlib
import contextvars
import ipaddress
import json
import secrets
import socket
import threading
import time
from identity import destination, verify_description
from lifecycle import Heartbeat, HEARTBEAT_INTERVAL, DESKTOP_START_TIMEOUT
from authorization import GrantWindow, SIGNALLING_VERSION, offerer_id
from close_history import history
from wire import DESKTOP_MODES

CHUNK = 16384
WINDOW = 262144
MAX_WINDOW = 1048576
SCTP_BUFFER_LIMIT = 131072
DESKTOP_MAX_CWND = 98304
DESKTOP_CONGESTED_CWND = 49152
DESKTOP_CONGESTED_RTT_MS = 100.0
MAX_STREAMS = 32
PROTOCOL = "remote-link/tcp-v1"
_ICE_PACING_GATE = contextvars.ContextVar('_rl_ice_pacing_gate', default=None)


def sdp_nat_remapped(sdp):
    """Return True when an SDP's IPv4 UDP srflx candidate shows NAT port rewriting (port != rport)."""
    for line in (sdp or '').splitlines():
        fields = line.split()
        if line.startswith('a=candidate:') and len(fields) >= 12 and \
                fields[2].lower() == 'udp' and fields[7] == 'srflx':
            try:
                pub_port = int(fields[5])
                rport_idx = fields.index('rport')
                rport = int(fields[rport_idx + 1])
                return pub_port != rport
            except (ValueError, IndexError):
                continue
    return False


def answer_pacing_delay(local_sdp, remote_sdp):
    """Return Answerer WAN ICE pacing grace window (seconds) after Answer upload.

    Prevents early-inbound conntrack poisoning on strict port-remapping home/ISP
    NAT routers where an unsolicited packet arriving before the Offerer opens its
    outbound pinhole can black-hole the mapped port. The gate still releases
    immediately upon receiving the Offerer's first UDP datagram.
    """
    if ' typ srflx' not in (local_sdp or '') or ' typ srflx' not in (remote_sdp or ''):
        return 0.0
    self_remapped = sdp_nat_remapped(local_sdp)
    peer_remapped = sdp_nat_remapped(remote_sdp)
    if peer_remapped and not self_remapped:
        return 1.8
    if peer_remapped and self_remapped:
        return 0.25
    return 0.0


class IcePacingGate:
    """Hold Answerer's WAN peer ICE probes until Answer upload + grace/first inbound."""

    def __init__(self, stun_host=None):
        self.stun_host = stun_host
        self.released = False
        self.closed = False
        self.transports = []
        self.pending = {}
        self.timer = None

    def _should_hold(self, addr):
        if self.released or self.closed or not isinstance(addr, tuple) or len(addr) < 2:
            return False
        host, port = addr[0], addr[1]
        if host == self.stun_host or port in (3478, 34780):
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return not (ip.is_private or ip.is_loopback or ip.is_link_local)

    def attach(self, transport, protocol):
        orig_sendto = transport.sendto
        self.transports.append((transport, orig_sendto))

        def gated_sendto(data, addr=None):
            if addr is not None and self._should_hold(addr):
                key = (transport, addr)
                if key in self.pending or len(self.pending) < 32:
                    self.pending[key] = bytes(data)
                return
            return orig_sendto(data, addr)

        transport.sendto = gated_sendto
        orig_recv = protocol.datagram_received

        def gated_recv(data, source):
            if not self.released and not self.closed and isinstance(source, tuple) and len(source) >= 2:
                host, port = source[0], source[1]
                if host != self.stun_host and port not in (3478, 34780):
                    self.release()
            return orig_recv(data, source)

        protocol.datagram_received = gated_recv

    def release(self):
        if self.released:
            return
        self.released = True
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        queued = list(self.pending.items())
        self.pending.clear()
        send_map = {t: fn for t, fn in self.transports}
        for transport, orig_sendto in self.transports:
            transport.sendto = orig_sendto
        if self.closed:
            return
        for (transport, addr), data in queued:
            if not transport.is_closing():
                with contextlib.suppress(OSError):
                    send_map[transport](data, addr)

    def schedule_release(self, delay):
        if self.released or self.closed:
            return
        if delay <= 0:
            self.release()
            return
        self.timer = asyncio.get_running_loop().call_later(delay, self.release)

    def close(self):
        self.closed = True
        self.released = True
        self.pending.clear()
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        for transport, orig_sendto in self.transports:
            transport.sendto = orig_sendto


def traversal_description(sdp, window=0):
    """Small experimental port-prediction window on an observed srflx IP.

    These are additional ICE CHECK targets, never a selected-pair claim or a
    relay. Only authenticated ICE replies can nominate a pair; DTLS must
    then verify the peer's signed fingerprint. The default lab is unchanged.
    Hard bound: at most eight neighbouring ports, same observed public IP.
    """
    if type(window) is not int or not 0 <= window <= 8:
        raise ValueError('NAT 探测窗口超出安全边界')
    if not window:
        return sdp
    lines = sdp.splitlines()
    candidates = [line for line in lines if line.startswith('a=candidate:')]
    output, generated = [], 0
    for line in lines:
        if line == 'a=end-of-candidates':
            for candidate in candidates:
                fields = candidate.split()
                if len(fields) < 8 or fields[2].lower() != 'udp' or fields[7] != 'srflx':
                    continue
                address = ipaddress.IPv4Address(fields[4])
                if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local:
                    continue
                if any(address in block for block in [ipaddress.ip_network('10.0.0.0/8'),
                        ipaddress.ip_network('172.16.0.0/12'), ipaddress.ip_network('192.168.0.0/16')]):
                    continue
                for index in range(1, window + 1):
                    port = int(fields[5]) + index
                    if port > 65535 or generated >= window or len(candidates) + generated >= 24:
                        break
                    hint = fields.copy()
                    # RFC 8445 foundation: <= 32 ice-chars, not an SDP label
                    # with a hyphen appended to an already 32-byte foundation.
                    foundation = fields[0].removeprefix('a=candidate:')
                    hint[0] = 'a=candidate:' + foundation[:28] + 'p' + str(index)
                    hint[3] = str(max(1, int(fields[3]) - 100 * index))
                    hint[5] = str(port)
                    output.append(' '.join(hint))
                    generated += 1
        output.append(line)
    return '\r\n'.join(output) + '\r\n'


def dense_srflx_description(sdp, extra=8):
    """Fill missing +1..+16 adjacent ports on a remapped peer's signed public srflx IP.

    Runs strictly AFTER Ed25519 SDP verification. Enables traversing sequential +1
    symmetric NATs even when the remote peer only advertised stride-2 hints, while
    staying on the exact signed public IP and within the 24-candidate bound.
    """
    if not extra or not sdp_nat_remapped(sdp):
        return sdp
    lines = sdp.splitlines()
    candidates = [line for line in lines if line.startswith('a=candidate:')]
    if len(candidates) >= 24:
        return sdp
    base = None
    existing = set()
    for candidate in candidates:
        fields = candidate.split()
        if len(fields) < 8 or fields[2].lower() != 'udp' or fields[7] != 'srflx':
            continue
        try:
            address = ipaddress.IPv4Address(fields[4])
            port = int(fields[5])
        except ValueError:
            continue
        if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_link_local:
            continue
        if any(address in block for block in (ipaddress.ip_network('10.0.0.0/8'),
                ipaddress.ip_network('172.16.0.0/12'), ipaddress.ip_network('192.168.0.0/16'))):
            continue
        existing.add((fields[4], port))
        if base is None:
            base = (fields, port)
    if base is None:
        return sdp
    base_fields, base_port = base
    foundation = base_fields[0].removeprefix('a=candidate:')
    additions = []
    for offset in range(1, 17):
        if len(additions) >= extra or len(candidates) + len(additions) >= 24:
            break
        port = base_port + offset
        if port > 65535 or (base_fields[4], port) in existing:
            continue
        hint = base_fields.copy()
        hint[0] = 'a=candidate:' + foundation[:27] + 'r' + str(offset)
        hint[3] = str(max(1, int(base_fields[3]) - 50 * offset))
        hint[5] = str(port)
        additions.append(' '.join(hint))
        existing.add((base_fields[4], port))
    if not additions:
        return sdp
    output = []
    inserted = False
    for line in lines:
        if line == 'a=end-of-candidates' and not inserted:
            output.extend(additions)
            inserted = True
        output.append(line)
    if not inserted:
        output.extend(additions)
    return '\r\n'.join(output) + '\r\n'


def control(value):
    if not isinstance(value, str) or len(value) > 1024:
        raise ValueError("数据通道控制消息无效")
    result = json.loads(value)
    if not isinstance(result, dict):
        raise ValueError("数据通道控制消息无效")
    return result


def incoming_desktop_ready(agent):
    if agent.desktop_clients.available():
        return True
    desktop_ok = getattr(agent, "desktop_available", None)
    return bool(getattr(agent, "auto_token", None) and callable(desktop_ok) and desktop_ok())


def sdp_srflx_ips(sdp):
    """Return public IPv4 srflx addresses advertised in a verified SDP."""
    private_blocks = (
        ipaddress.ip_network('10.0.0.0/8'),
        ipaddress.ip_network('172.16.0.0/12'),
        ipaddress.ip_network('192.168.0.0/16'),
    )
    ips = set()
    for line in (sdp or '').splitlines():
        fields = line.split()
        if line.startswith('a=candidate:') and len(fields) >= 8 and \
                fields[2].lower() == 'udp' and fields[7] == 'srflx':
            try:
                address = ipaddress.IPv4Address(fields[4])
            except ValueError:
                continue
            if address.is_loopback or address.is_link_local or \
                    address.is_multicast or address.is_unspecified or \
                    any(address in block for block in private_blocks):
                continue
            ips.add(str(address))
    return ips


def reachable_description(sdp, physical_network=None, local_srflx_ips=None):
    """Prune off-LAN private host candidates AFTER signature verification.

    Never send checks for the peer's unrelated LAN through the home router,
    creating needless CGNAT mappings. Same-physical-LAN candidates stay usable,
    and peers sharing the same public srflx IP (multi-VLAN office/campus NAT
    without hairpinning) keep private host candidates for direct inter-VLAN P2P.
    This does not nominate a pair or add any unadvertised address.
    """
    if physical_network is None or ' typ srflx' not in sdp:
        return sdp
    if local_srflx_ips and (sdp_srflx_ips(sdp) & set(local_srflx_ips)):
        return sdp
    output = []
    for line in sdp.splitlines():
        fields = line.split()
        if line.startswith('a=candidate:') and len(fields) >= 8 and fields[7] == 'host':
            address = ipaddress.ip_address(fields[4])
            if address.is_private and address not in physical_network:
                continue
        output.append(line)
    return '\r\n'.join(output) + '\r\n'


def _negotiated_window(value):
    window = value.get("window")
    if window is None:
        return WINDOW
    if type(window) is not int or not WINDOW <= window <= MAX_WINDOW:
        raise ValueError("接收窗口无效")
    return window


class Bridge:
    def __init__(self, link, channel, outgoing=False):
        self.link, self.channel, self.outgoing = link, channel, outgoing
        self.reader = self.writer = None
        self.ready, self.opened, self.flow = asyncio.Event(), asyncio.Event(), asyncio.Event()
        # Byte credit is the memory bound. Allow small TCP frames without
        # exhausting a queue sized only for full 16 KiB chunks.
        self.queue = asyncio.Queue(maxsize=4097)  # <= 4096 frames plus one FIN
        self.send_window = WINDOW
        self.receive_window = WINDOW
        self.credit = 0
        self.receive_credit = WINDOW
        self.closed = False
        self.tasks = set()
        self.started = False
        self.error = None
        self.read_done = self.peer_eof = self.write_done = self.eof_ack = False
        # Cap SCTP queue depth below the negotiated credit window so bulk
        # video frames do not starve heartbeats or input in aiortc's FIFO.
        channel.bufferedAmountLowThreshold = SCTP_BUFFER_LIMIT // 2

        @channel.on("open")
        def on_open():
            self.opened.set()

        @channel.on("bufferedamountlow")
        def buffered():
            self.flow.set()

        @channel.on("close")
        def on_close():
            self.close()

        @channel.on("message")
        def on_message(data):
            try:
                if isinstance(data, bytes):
                    if self.peer_eof or not self.ready.is_set() or not 0 < len(data) <= CHUNK or len(data) > self.receive_credit:
                        raise ValueError("数据通道超出接收窗口")
                    self.receive_credit -= len(data)
                    self.queue.put_nowait(data)
                    self.link.received += len(data)
                    return
                value = control(data)
                op = value.get("op")
                if op == "open" and not self.outgoing and not self.started:
                    self.started = True
                    self.spawn(self.accept(value))
                elif op == "ready" and self.outgoing and not self.ready.is_set():
                    if value.get("credit") != WINDOW:
                        raise ValueError("接收窗口无效")
                    negotiated = _negotiated_window(value)
                    self.send_window = self.receive_window = negotiated
                    self.credit = negotiated
                    self.receive_credit = negotiated
                    self.ready.set()
                    self.flow.set()
                    if hasattr(self.link, 'stream_opened'):
                        self.link.stream_opened()
                elif op == "credit" and self.ready.is_set():
                    size = value.get("bytes")
                    if type(size) is not int or not 0 < size <= self.send_window or self.credit + size > self.send_window:
                        raise ValueError("流控窗口无效")
                    self.credit += size
                    self.flow.set()
                elif op == "eof" and self.ready.is_set() and not self.peer_eof:
                    if getattr(self.link, 'mode', None) in DESKTOP_MODES:
                        self.close(reason="stream_peer_eof")
                        return
                    self.peer_eof = True
                    self.queue.put_nowait(None)
                elif op == "eof-ack" and self.read_done and not self.eof_ack:
                    self.eof_ack = True
                    self.finish()
                elif op == "close":
                    self.close(reason="stream_peer_close")
                else:
                    raise ValueError("数据通道状态无效")
            except (ValueError, TypeError, asyncio.QueueFull):
                self.close("P2P 数据通道协议错误", reason="stream_protocol_error")

        if channel.readyState == "open":
            self.opened.set()

    def spawn(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def close(self, error=None, reason=None):
        if self.closed:
            return
        self.closed = True
        self.error = error
        self.ready.set()
        self.opened.set()
        self.flow.set()
        if self.channel.readyState == "open":
            with contextlib.suppress(Exception):
                self.channel.send(json.dumps({"op": "close"}))
        self.channel.close()
        if self.writer is not None:
            self.writer.close()
        for task in list(self.tasks):
            task.cancel()
        self.link.bridges.discard(self)
        if hasattr(self.link, 'stream_closed'):
            try:
                self.link.stream_closed(reason)
            except TypeError:
                self.link.stream_closed()

    def finish(self):
        # A TCP FIN does not mean the reverse stream has finished. Wait for
        # both half-closes and an acknowledgement that our bytes were drained.
        if self.write_done and self.eof_ack:
            self.close()

    async def accept(self, message):
        try:
            if message.get("credit") != WINDOW:
                raise ValueError("接收窗口无效")
            negotiated = _negotiated_window(message)
            grant = await asyncio.to_thread(self.link.engine.agent.rpc, "check", lease=self.link.lease)
            if not grant["incoming"] or grant["mode"] != self.link.mode or grant["device_key"] != self.link.peer_key:
                raise ValueError("连接授权已撤销")
            agent = self.link.engine.agent
            if self.link.mode in DESKTOP_MODES and not incoming_desktop_ready(agent):
                raise ValueError('被控端客户端已关闭')
            if self.link.mode == "lan":
                host, port = destination(message.get("host"), message.get("port"), grant["networks"], agent.excluded)
            else:
                if "host" in message or "port" in message:
                    raise ValueError("固定服务禁止自定义目的地址")
                ports = getattr(agent, "service_ports", {"desktop": 5900, "desktop-view": 5901, "ssh": 2222, "web": 8091})
                host, port = "127.0.0.1", ports[self.link.mode]
            if self.link.mode == "ssh" or (self.link.mode == "lan" and port == 22):
                await asyncio.to_thread(agent.allow_ssh_key, grant["ssh_key"])
            if hasattr(agent, "service_socket"):
                bound = await asyncio.to_thread(agent.service_socket, host, port)
                bound.setblocking(False)
                try:
                    self.reader, self.writer = await asyncio.wait_for(asyncio.open_connection(sock=bound), 5)
                except BaseException:
                    bound.close()
                    raise
            else:
                self.reader, self.writer = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            if self.closed:
                self.writer.close()
                return
            self.send_window = self.receive_window = negotiated
            self.credit = negotiated
            self.receive_credit = negotiated
            reply = {"op": "ready", "credit": WINDOW}
            if negotiated > WINDOW:
                reply["window"] = negotiated
            self.channel.send(json.dumps(reply))
            self.ready.set()
            self.flow.set()
            self.link.stream_opened()
            self.spawn(self.read_tcp())
            self.spawn(self.write_tcp())
        except Exception:
            # No credentials/remote payloads in logs or error messages.
            self.close("被控端服务或访问授权不可用")

    async def attach(self, sock, address):
        try:
            self.reader, self.writer = await asyncio.open_connection(sock=sock)
            await asyncio.wait_for(self.opened.wait(), 10)
            if self.closed:
                raise ConnectionError("P2P 通道已关闭")
            message = {"op": "open", "credit": WINDOW, "window": MAX_WINDOW}
            if address is not None:
                message.update(host=address[0], port=address[1])
            self.channel.send(json.dumps(message))
            await asyncio.wait_for(self.ready.wait(), 10)
            if self.closed:
                raise ConnectionError(self.error or "P2P 对端拒绝连接")
            self.spawn(self.read_tcp())
            self.spawn(self.write_tcp())
            return self
        except BaseException:
            self.close()
            sock.close()
            raise

    async def read_tcp(self):
        try:
            while not self.closed:
                while not self.closed and (self.credit == 0 or self.channel.bufferedAmount > SCTP_BUFFER_LIMIT):
                    self.flow.clear()
                    try:
                        await asyncio.wait_for(self.flow.wait(), 0.25)
                    except asyncio.TimeoutError:
                        pass
                if self.closed:
                    break
                data = await self.reader.read(min(CHUNK, self.credit))
                if not data:
                    if getattr(self.link, 'mode', None) in DESKTOP_MODES:
                        self.close(reason="stream_local_eof")
                        return
                    self.read_done = True
                    self.channel.send(json.dumps({"op": "eof"}))
                    self.finish()
                    return
                self.credit -= len(data)
                self.channel.send(data)
                self.link.sent += len(data)
        except (OSError, ConnectionError):
            self.close("本机连接已中断", reason="stream_local_io")

    async def write_tcp(self):
        pending_credit = 0
        try:
            while not self.closed:
                data = await self.queue.get()
                if data is None:
                    if pending_credit > 0:
                        self.receive_credit += pending_credit
                        self.channel.send(json.dumps({"op": "credit", "bytes": pending_credit}))
                        pending_credit = 0
                    if self.writer.can_write_eof():
                        self.writer.write_eof()
                        await self.writer.drain()
                    self.write_done = True
                    self.channel.send(json.dumps({"op": "eof-ack"}))
                    self.finish()
                    return
                self.writer.write(data)
                pending_credit += len(data)
                if self.queue.empty():
                    await self.writer.drain()
                if pending_credit >= min(self.receive_window // 4, 131072) or (self.queue.empty() and pending_credit > 0):
                    self.receive_credit += pending_credit
                    self.channel.send(json.dumps({"op": "credit", "bytes": pending_credit}))
                    pending_credit = 0
        except (OSError, ConnectionError):
            self.close()


class Link:
    def __init__(self, engine, info):
        from aiortc import RTCPeerConnection, RTCConfiguration, RTCIceServer
        self.engine, self.lease, self.mode = engine, info["lease"], info["mode"]
        self.incoming, self.peer_key, self.peer_id = info["incoming"], info["device_key"], info["device_id"]
        self.authorization = GrantWindow(engine.agent.authorization_key, engine.agent.device.public,
            engine.agent.identity, info, engine.agent.device_credentials.server_now())
        if info.get('signalling_version') not in (None, SIGNALLING_VERSION):
            raise ValueError('两端与协调服务的 P2P 协议版本不一致，请同步更新')
        # Preserve the retained coordinator's existing wire protocol while
        # independently updating the capture component. No unauthenticated or
        # relay transport is introduced by legacy SDP-role compatibility.
        self.offerer = not self.incoming if info.get('signalling_version') is None else \
            offerer_id(self.authorization.claims) == engine.agent.identity
        self.authorization_info = info
        engine.agent.peer_pins.check(self.peer_id, self.peer_key)
        self.networks = info["networks"]
        self.peer_name = info.get('name', '')
        self.pc = RTCPeerConnection(RTCConfiguration(iceServers=[RTCIceServer(
            urls=getattr(engine.agent, "stun_uri", "stun:p2p-coordinator:3478"))]))
        self.ready = asyncio.Event()
        self.bridges, self.sent, self.received = set(), 0, 0
        self.closed = False
        self.created = time.monotonic()
        self.clock = time.monotonic
        self.ready_at = None
        self.desktop_started = False
        self.watchdog = None
        self._pacing_gate = None
        self.nat_rebinds = 0
        self._nat_guard_installed = False
        self._cwnd_guard_installed = False
        self._min_rtt_ms = None
        self.heartbeat = Heartbeat()
        self.marker_window, self.marker_messages = self.clock(), 0
        self.marker = self.pc.createDataChannel("rl-ready", negotiated=True, id=0, protocol=PROTOCOL)
        self.chat_id = None
        if self.mode == "chat":
            self.chat_id = engine.agent.chat.register(self.lease, self.peer_id)
            self.chat_channel = self.pc.createDataChannel("rl-chat", negotiated=True, id=1,
                ordered=True, protocol="remote-link/chat-v1")
            @self.chat_channel.on("open")
            def chat_ready():
                engine.agent.chat.connected(self.chat_id)
            @self.chat_channel.on("message")
            def chat_message(data):
                try:
                    engine.agent.chat.receive(self.chat_id, data)
                    self.received += len(data.encode('utf8'))
                except ValueError as error:
                    if str(error) != "重复聊天消息":
                        asyncio.create_task(self.close())
                except (KeyError, TypeError):
                    asyncio.create_task(self.close())

        @self.marker.on("open")
        def ready():
            self.ready.set()
            self.ready_at = self.clock()
            self.heartbeat = Heartbeat()
            self._install_nat_rebind_guard()
            self._install_desktop_cwnd_guard()
            if self.watchdog is None:
                self.watchdog = asyncio.create_task(self.watch())

        @self.marker.on("message")
        def message(data):
            try:
                now = self.clock()
                if now - self.marker_window >= HEARTBEAT_INTERVAL:
                    self.marker_window, self.marker_messages = now, 0
                self.marker_messages += 1
                if self.marker_messages > 32 or self.marker.bufferedAmount > 4096:
                    raise ValueError('心跳消息超过限制')
                value = control(data)
                if value == {'op': 'end'}:
                    asyncio.create_task(self.close('peer_end'))
                    return
                reply = self.heartbeat.receive(value)
                if reply is not None:
                    self._send_priority_marker(json.dumps(reply))
            except (ValueError, TypeError, KeyError):
                asyncio.create_task(self.close('invalid_peer_heartbeat'))

        @self.marker.on('close')
        def marker_closed():
            asyncio.create_task(self.close('peer_marker_closed'))

        @self.pc.on("connectionstatechange")
        async def state():
            if self.pc.connectionState in ("closed", "failed"):
                await self.close('transport_' + self.pc.connectionState)

        @self.pc.on("datachannel")
        def incoming(channel):
            if self.closed or self.mode == "chat" or not self.incoming or len(self.bridges) >= (1 if self.mode in DESKTOP_MODES else MAX_STREAMS) or channel.protocol != PROTOCOL or not channel.ordered or channel.maxRetransmits is not None or channel.maxPacketLifeTime is not None or not channel.label.startswith("rl-tcp-"):
                channel.close()
                return
            bridge = Bridge(self, channel)
            self.bridges.add(bridge)

    def stream_opened(self):
        if self.mode in DESKTOP_MODES:
            self.desktop_started = True

    def stream_closed(self, reason=None):
        if self.mode in DESKTOP_MODES and self.desktop_started and not self.bridges and not self.closed:
            asyncio.create_task(self.close(reason or 'local_stop'))

    def _send_priority_marker(self, text):
        """Send a small marker/heartbeat message ahead of queued bulk video chunks."""
        sctp = getattr(self.pc, 'sctp', None)
        queue = getattr(sctp, '_data_channel_queue', None)
        if queue is not None and len(queue) > 0:
            before = len(queue)
            self.marker.send(text)
            if len(queue) == before + 1 and queue[-1][0] is self.marker:
                item = queue.pop()
                # Preserve strict FIFO order among marker (stream 0) messages
                # while jumping ahead of bulk video/data streams.
                prefix = []
                while queue and queue[0][0] is self.marker:
                    prefix.append(queue.popleft())
                queue.appendleft(item)
                for prev in reversed(prefix):
                    queue.appendleft(prev)
            return
        self.marker.send(text)

    def _install_nat_rebind_guard(self):
        """Adopt a peer's remapped UDP port on the same IP after STUN auth.

        aioice verifies STUN USERNAME and HMAC-SHA1 MESSAGE-INTEGRITY (from the
        Ed25519-signed SDP password) in request_received() before calling
        check_incoming(). When a peer behind CGNAT/symmetric NAT rebinds its
        source port mid-session, query_consent() uses nominate=False so aioice
        otherwise keeps transmitting to the dead old port until timeout.
        """
        if getattr(self, '_nat_guard_installed', False):
            return
        sctp = getattr(self.pc, 'sctp', None)
        dtls = getattr(sctp, 'transport', None)
        ice_transport = getattr(dtls, 'transport', None)
        connection = getattr(ice_transport, '_connection', None)
        original = getattr(connection, 'check_incoming', None)
        if not callable(original):
            return
        self._nat_guard_installed = True
        link = self

        def guarded_check_incoming(message, addr, protocol):
            nominated = getattr(connection, '_nominated', {}).get(1)
            if (
                not link.closed
                and nominated is not None
                and protocol is nominated.protocol
                and nominated.remote_candidate.type != 'relay'
                and isinstance(addr, tuple)
                and len(addr) >= 2
                and addr[0] == nominated.remote_candidate.host
                and addr[1] != nominated.remote_candidate.port
            ):
                nominated.remote_candidate.port = addr[1]
                link.nat_rebinds += 1
            return original(message, addr, protocol)

        connection.check_incoming = guarded_check_incoming

    def _desktop_cwnd_cap(self, sctp):
        srtt = getattr(sctp, '_srtt', None)
        srtt_ms = float(srtt) * 1000.0 if isinstance(srtt, (int, float)) and srtt > 0 else None
        hb_rtt = getattr(self.heartbeat, 'last_rtt_ms', None)
        hb_ms = float(hb_rtt) if isinstance(hb_rtt, (int, float)) and hb_rtt > 0 else None
        samples = [v for v in (srtt_ms, hb_ms) if v is not None]
        if not samples:
            return DESKTOP_MAX_CWND
        min_sample = min(samples)
        prev_min = getattr(self, '_min_rtt_ms', None)
        if prev_min is None or min_sample < prev_min:
            self._min_rtt_ms = max(5.0, min_sample)
        threshold = max(DESKTOP_CONGESTED_RTT_MS, self._min_rtt_ms * 3.0)
        # Only tighten cwnd on real queueing congestion (sustained SRTT or
        # elevated RTT with substantial data in flight), never on an idle Wi-Fi
        # background scan spike.
        congested_srtt = srtt_ms is not None and srtt_ms > threshold
        congested_hb = (
            hb_ms is not None
            and hb_ms > threshold
            and getattr(sctp, '_flight_size', 0) >= CHUNK
        )
        if congested_srtt or congested_hb:
            return DESKTOP_CONGESTED_CWND
        return DESKTOP_MAX_CWND

    def _install_desktop_cwnd_guard(self):
        """Bound SCTP congestion window and avoid per-chunk flush bubbles on desktop links.

        1. Caps _cwnd to prevent 160+ KiB unpaced Wi-Fi bufferbloat spikes while
           leaving enough window (96 KiB / 48 KiB congested) for smooth 3440x1440
           desktop frames. Bulk lan/ssh links remain uncapped.
        2. aiortc's _data_channel_flush only pops one 16 KiB message when
           _outbound_queue is empty, which can stall a full RTT after _transmit
           empties _outbound_queue. Immediately refilling when _outbound_queue
           drains keeps multi-chunk frames pipelined smoothly within _cwnd.
        """
        if self.mode not in DESKTOP_MODES or getattr(self, '_cwnd_guard_installed', False):
            return
        sctp = getattr(self.pc, 'sctp', None)
        original = getattr(sctp, '_transmit', None)
        if sctp is None or not callable(original):
            return
        self._cwnd_guard_installed = True
        self._min_rtt_ms = None
        link = self
        flush_scheduled = False

        async def guarded_transmit():
            nonlocal flush_scheduled
            cap = link._desktop_cwnd_cap(sctp)
            if getattr(sctp, '_cwnd', 0) > cap:
                sctp._cwnd = cap
            result = await original()
            if (
                not flush_scheduled
                and not getattr(sctp, '_outbound_queue', None)
                and getattr(sctp, '_data_channel_queue', None)
                and getattr(sctp, '_flight_size', 0) < cap
                and callable(getattr(sctp, '_data_channel_flush', None))
            ):
                flush_scheduled = True

                async def refill():
                    nonlocal flush_scheduled
                    flush_scheduled = False
                    if not link.closed:
                        await sctp._data_channel_flush()

                asyncio.ensure_future(refill())
            return result

        sctp._transmit = guarded_transmit

    def _send_stun_probe(self):
        """Send an authenticated STUN consent probe when heartbeats stall."""
        sctp = getattr(self.pc, 'sctp', None)
        dtls = getattr(sctp, 'transport', None)
        ice_transport = getattr(dtls, 'transport', None)
        connection = getattr(ice_transport, '_connection', None)
        if connection is None:
            return
        pair = getattr(connection, '_nominated', {}).get(1)
        if pair is None or pair.remote_candidate.type == 'relay':
            return
        remote_password = getattr(connection, 'remote_password', None)
        if not remote_password:
            return
        with contextlib.suppress(Exception):
            request = connection.build_request(pair, nominate=False)
            request.add_message_integrity(remote_password.encode('utf8'))
            pair.protocol.send_stun(request, pair.remote_addr)

    def sctp_diagnostics(self):
        sctp = getattr(self.pc, 'sctp', None)
        if sctp is None:
            return None
        dtls = getattr(sctp, 'transport', None)
        info = {
            'state': getattr(sctp, 'state', None),
            'cwnd': getattr(sctp, '_cwnd', None),
            'flight_size': getattr(sctp, '_flight_size', None),
            'rto': round(float(sctp._rto), 2) if getattr(sctp, '_rto', None) is not None else None,
            't3_active': getattr(sctp, '_t3_handle', None) is not None,
            'sent_queue': len(getattr(sctp, '_sent_queue', ())),
            'outbound_queue': len(getattr(sctp, '_outbound_queue', ())),
            'data_channel_queue': len(getattr(sctp, '_data_channel_queue', ())),
            'nat_rebinds': getattr(self, 'nat_rebinds', 0),
        }
        if dtls is not None:
            info['dtls_state'] = getattr(dtls, 'state', None)
            info['dtls_tx_packets'] = getattr(dtls, '_RTCDtlsTransport__tx_packets', None)
            info['dtls_rx_packets'] = getattr(dtls, '_RTCDtlsTransport__rx_packets', None)
        return info

    async def watch(self):
        try:
            while not self.closed:
                if self.authorization.expired(self.engine.agent.device_credentials.server_now()):
                    await self.close('grant_expired')
                    return
                if self.heartbeat.expired():
                    await self.close('peer_heartbeat_timeout')
                    return
                if self.mode in DESKTOP_MODES and not self.desktop_started and \
                        self.clock() - self.ready_at >= DESKTOP_START_TIMEOUT:
                    await self.close('desktop_start_timeout')
                    return
                if self.mode in DESKTOP_MODES and not (
                        incoming_desktop_ready(self.engine.agent) if self.incoming else
                        (self.desktop_started or self.engine.agent.desktop_clients.available())):
                    await self.close('local_gui_missing')
                    return
                if self.marker.readyState != 'open':
                    await self.close('peer_marker_not_open')
                    return
                if self.clock() - self.heartbeat.last_reply >= HEARTBEAT_INTERVAL * 2:
                    self._send_stun_probe()
                if self.marker.bufferedAmount < 512:
                    self._send_priority_marker(json.dumps(self.heartbeat.ping()))
                await asyncio.sleep(HEARTBEAT_INTERVAL)
        except asyncio.CancelledError:
            pass
        except Exception:
            await self.close('peer_watch_failed')

    async def _upload_signal(self, kind, sdp):
        # Signed SDP is deterministic and idempotent on the coordinator; retry
        # transient cross-border TLS/TCP drops before aborting P2P setup.
        from wire import Denied
        description = self.engine.agent.device.sign(self.lease, kind, sdp)
        for attempt, delay in enumerate((0.4, 0.8, 1.2, None)):
            if self.closed:
                raise ConnectionError('远程控制已经结束')
            try:
                await asyncio.to_thread(self.engine.agent.rpc, "signal", lease=self.lease,
                                        description=description)
                return
            except Exception as error:
                transient = isinstance(error, (OSError, TimeoutError, asyncio.TimeoutError)) or \
                    (isinstance(error, Denied) and error.status >= 500)
                if not transient or delay is None or self.closed:
                    raise
                await asyncio.sleep(delay)

    async def offer(self):
        await self.pc.setLocalDescription(await self.pc.createOffer())
        local_sdp = self.pc.localDescription.sdp
        ips = sdp_srflx_ips(local_sdp)
        if ips:
            self.engine.local_srflx_ips = ips
        sdp = traversal_description(local_sdp,
                                    getattr(self.engine.agent, 'nat_prediction_window', 0))
        await self._upload_signal("offer", sdp)

    async def answer(self, description):
        from aiortc import RTCSessionDescription
        verify_description(description, self.peer_key, self.lease, "offer")
        sdp = dense_srflx_description(
            reachable_description(
                description['sdp'],
                getattr(self.engine.agent, 'peer_host_network', None),
                getattr(self.engine, 'local_srflx_ips', None),
            ),
            getattr(self.engine.agent, 'nat_prediction_window', 0))
        gate = None
        if sdp_nat_remapped(sdp):
            stun_host = getattr(getattr(self.engine.agent, 'transport', None), 'server_ip', None)
            gate = IcePacingGate(stun_host=stun_host)
            self._pacing_gate = gate
        token = _ICE_PACING_GATE.set(gate) if gate is not None else None
        try:
            await self.pc.setRemoteDescription(RTCSessionDescription(sdp=sdp, type="offer"))
            await self.pc.setLocalDescription(await self.pc.createAnswer())
        except BaseException:
            if gate is not None:
                gate.close()
            raise
        finally:
            if token is not None:
                _ICE_PACING_GATE.reset(token)
        local_sdp = self.pc.localDescription.sdp
        ips = sdp_srflx_ips(local_sdp)
        if ips:
            self.engine.local_srflx_ips = ips
        answer_sdp = traversal_description(local_sdp,
                                           getattr(self.engine.agent, 'nat_prediction_window', 0))
        try:
            await self._upload_signal("answer", answer_sdp)
        except BaseException:
            if gate is not None:
                gate.close()
            raise
        if gate is not None:
            gate.schedule_release(answer_pacing_delay(local_sdp, sdp))

    async def remote_answer(self, description):
        from aiortc import RTCSessionDescription
        verify_description(description, self.peer_key, self.lease, "answer")
        local_ips = sdp_srflx_ips(self.pc.localDescription.sdp) if self.pc.localDescription else set()
        local_ips = local_ips or getattr(self.engine, 'local_srflx_ips', None)
        sdp = dense_srflx_description(
            reachable_description(
                description['sdp'],
                getattr(self.engine.agent, 'peer_host_network', None),
                local_ips,
            ),
            getattr(self.engine.agent, 'nat_prediction_window', 0))
        await self.pc.setRemoteDescription(RTCSessionDescription(sdp=sdp, type="answer"))

    def pair(self):
        # aiortc / aioice are pinned. There is no public selected-pair API;
        # read their nominated pair for diagnostics, NEVER force selection.
        if self.pc.sctp is None:
            return None
        nominated = self.pc.sctp.transport.transport._connection._nominated
        pair = nominated.get(1)
        if pair is None:
            return None
        local, remote = pair.local_candidate, pair.remote_candidate
        if "relay" in (local.type, remote.type):
            raise ValueError("不允许中继通道")
        return {"local": f"{local.host}:{local.port}", "remote": f"{remote.host}:{remote.port}",
                "local_type": local.type, "remote_type": remote.type}

    def udp_diagnostics(self):
        sctp = getattr(self.pc, 'sctp', None)
        dtls = getattr(sctp, 'transport', None)
        ice_transport = getattr(dtls, 'transport', None)
        connection = getattr(ice_transport, '_connection', None)
        protocols = getattr(connection, '_protocols', None)
        if not protocols:
            return []
        return [dict(getattr(protocol, '_rl_diagnostics', {})) for protocol in protocols]

    async def open_stream(self, sock, address):
        if self.mode == "chat":
            sock.close()
            raise ValueError("聊天授权不能打开桌面、SSH 或 TCP 数据流")
        if self.closed or not self.ready.is_set() or self.pc.connectionState != "connected" or not self.pair():
            sock.close()
            raise ConnectionError("P2P 尚未直连")
        if len(self.bridges) >= (1 if self.mode in DESKTOP_MODES else MAX_STREAMS):
            sock.close()
            raise ConnectionError("P2P 流数量已达上限")
        if self.mode == "lan":
            destination(*(address or (None, None)), self.networks)
        elif address is not None:
            sock.close()
            raise ValueError("固定服务禁止指定目的地址")
        channel = self.pc.createDataChannel("rl-tcp-" + secrets.token_hex(8), ordered=True, protocol=PROTOCOL)
        bridge = Bridge(self, channel, outgoing=True)
        self.bridges.add(bridge)
        return await bridge.attach(sock, address)

    async def close(self, reason='local_stop'):
        if self.closed:
            return
        self.closed = True
        claims = getattr(self.authorization, 'claims', None)
        # Owner-only diagnostics, not a user-facing list of implementation
        # details. Fixed reasons, no credentials, signatures or packet contents.
        self.engine.agent.last_connection_close = {'mode': self.mode, 'reason': reason,
            'authorization_epoch': claims.get('epoch') if isinstance(claims, dict) else None,
            'heartbeat_age_seconds': round(self.clock() - self.heartbeat.last_reply, 2) if self.ready_at is not None else None,
            'heartbeat_pings': self.heartbeat.pings,
            'heartbeat_replies': self.heartbeat.replies,
            'heartbeat_rtt_ms': self.heartbeat.last_rtt_ms,
            'marker_buffered_bytes': self.marker.bufferedAmount,
            'sent_bytes': self.sent, 'received_bytes': self.received,
            'connection_state': self.pc.connectionState,
            'ice_state': getattr(self.pc, 'iceConnectionState', None),
            'sctp_diagnostics': self.sctp_diagnostics(),
            'udp_diagnostics': self.udp_diagnostics()}
        history(self.engine.agent).record(self.lease,
            self.engine.agent.last_connection_close | {'incoming': self.incoming})
        # Remove live state before any await/network cleanup. Poll must never
        # recreate a locally ended lease while the coordinator is unreachable.
        if self.engine.links.get(self.lease) is self:
            del self.engine.links[self.lease]
        self.engine.retire(self.lease)
        if self.watchdog is not None and self.watchdog is not asyncio.current_task():
            self.watchdog.cancel()
        gate = getattr(self, '_pacing_gate', None)
        if gate is not None:
            gate.close()
        if self.marker.readyState == 'open':
            with contextlib.suppress(Exception):
                self.marker.send(json.dumps({'op': 'end'}))
        if self.chat_id:
            self.engine.agent.chat.close(self.chat_id)
        self.ready.set()
        for bridge in list(self.bridges):
            bridge.close()
        try:
            await asyncio.wait_for(self.pc.close(), 3)
        except Exception:
            # Pinned aiortc/aioice fallback: even a stuck close task must not
            # retain the ICE UDP FDs. Never keep an abnormal PC "active".
            if self.pc.sctp is not None:
                connection = self.pc.sctp.transport.transport._connection
                for protocol in list(connection._protocols):
                    protocol.transport.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(connection.close(), 1)
        finally:
            await asyncio.to_thread(self.engine.agent.link_closed, self.lease)


class Engine:
    def __init__(self, agent):
        self.agent, self.links, self.pending = agent, {}, set()
        self.retired, self.releasing = {}, {}
        self.loop = asyncio.new_event_loop()
        from aioice import ice
        # This agent owns one asyncio ICE loop. Restrict host candidates and
        # bind each ICE socket to its selected NIC before handing it to aioice.
        ice.get_host_addresses = lambda use_ipv4, use_ipv6: [agent.interface["host"]] if use_ipv4 else []
        create_endpoint = self.loop.create_datagram_endpoint
        async def physical_endpoint(factory, *args, **kwargs):
            if kwargs.get("local_addr"):
                if kwargs["local_addr"][0] != agent.interface["host"] or kwargs["local_addr"][1] != 0:
                    raise OSError("拒绝在非物理网卡创建 ICE socket")
                bound = await asyncio.to_thread(agent.physical_socket, "udp")
                bound.setblocking(False)
                kwargs.pop("local_addr")
                kwargs.pop("family", None)
                kwargs["sock"] = bound
                try:
                    transport, protocol = await create_endpoint(factory, *args, **kwargs)
                    if getattr(agent, 'ice_diagnostics', False):
                        # Metadata counters only: never log STUN credentials,
                        # DTLS payload, application bytes or a full SDP.
                        from aioice import stun
                        counts = {'received': 0, 'binding_requests': 0, 'responses': 0,
                                  'errors': 0, 'other': 0, 'sources': {}}
                        original = protocol.datagram_received
                        def observed(data, source):
                            counts['received'] += 1
                            endpoint = source[0] + ':' + str(source[1])
                            if endpoint in counts['sources'] or len(counts['sources']) < 24:
                                counts['sources'][endpoint] = counts['sources'].get(endpoint, 0) + 1
                            try:
                                message = stun.parse_message(data)
                                if message.message_class == stun.Class.REQUEST:
                                    counts['binding_requests'] += 1
                                elif message.message_class == stun.Class.RESPONSE:
                                    counts['responses'] += 1
                                else:
                                    counts['errors'] += 1
                            except ValueError:
                                counts['other'] += 1
                            original(data, source)
                        protocol.datagram_received = observed
                        protocol._rl_diagnostics = counts
                    gate = _ICE_PACING_GATE.get()
                    if gate is not None:
                        gate.attach(transport, protocol)
                    return transport, protocol
                except BaseException:
                    bound.close()
                    raise
            raise OSError("ICE socket 必须显式绑定物理网卡")
        self.loop.create_datagram_endpoint = physical_endpoint
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True, name="p2p-ice")
        self.thread.start()
        self.poll_future = asyncio.run_coroutine_threadsafe(self.poll(), self.loop)
        self.monitor_future = asyncio.run_coroutine_threadsafe(self.monitor(), self.loop)

    async def monitor(self):
        while not self.agent.closed.is_set():
            if not self.agent.desktop_clients.available():
                self.agent.desktop_generation += 1
                await self.end_desktops('outgoing', reason='local_gui_missing')
                if not incoming_desktop_ready(self.agent):
                    await self.end_desktops('incoming', reason='local_gui_missing')
            callback = getattr(self.agent, 'authorization_renewed', None)
            if callback is not None:
                for link in list(self.links.values()):
                    if link.mode == 'lan' and not link.closed:
                        if link.authorization.expired(self.agent.device_credentials.server_now()):
                            await link.close()
                            continue
                        try:
                            # Local helper keepalive uses the last verified
                            # signed grant, even during a short SERVER outage.
                            await asyncio.to_thread(callback, link.authorization_info)
                        except Exception:
                            await link.close()
            await asyncio.sleep(1)

    def retire(self, lease):
        self.retired[lease] = time.monotonic() + 1800
        if lease not in self.releasing:
            task = asyncio.create_task(self.release(lease))
            self.releasing[lease] = task

    async def release(self, lease):
        try:
            for delay in (0, 1, 3):
                if delay:
                    await asyncio.sleep(delay)
                try:
                    await asyncio.to_thread(self.agent.rpc, 'release', lease=lease)
                    return
                except Exception:
                    pass
        finally:
            self.releasing.pop(lease, None)

    def run(self, coroutine, timeout=60):
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        try:
            return future.result(timeout)
        except concurrent.futures.TimeoutError as error:
            future.cancel()
            raise asyncio.TimeoutError('P2P 操作超时') from error
        except BaseException:
            future.cancel()
            raise

    async def incoming(self, info):
        link = None
        if info['lease'] in self.retired:
            return
        self.pending.add(info["lease"])
        try:
            link = Link(self, info)
            self.links[link.lease] = link
            if link.offerer:
                await asyncio.wait_for(link.offer(), 28)
            else:
                await asyncio.wait_for(link.answer(info["description"]), 28)
        except Exception as error:
            self.agent.last_p2p_failure = {'phase': 'answer', 'error_type': type(error).__name__,
                'connection_state': link.pc.connectionState if link else None,
                'ice_state': link.pc.iceConnectionState if link else None}
            if link:
                await link.close()
        finally:
            self.pending.discard(info["lease"])

    async def accept_description(self, link, description):
        self.pending.add(link.lease)
        try:
            if link.offerer:
                await link.remote_answer(description)
            else:
                await asyncio.wait_for(link.answer(description), 28)
        except Exception as error:
            self.agent.last_p2p_failure = {'phase': 'remote_description', 'error_type': type(error).__name__}
            await link.close('invalid_remote_description')
        finally:
            self.pending.discard(link.lease)

    async def poll(self):
        failures = 0
        while not self.agent.closed.is_set():
            try:
                value = await asyncio.to_thread(self.agent.rpc, "poll")
                failures = 0
                active = {info["lease"] for info in value["connections"]}
                self.retired = {key: until for key, until in self.retired.items()
                                if key in active and until > time.monotonic()}
                for lease, link in list(self.links.items()):
                    if lease not in active:
                        await link.close('coordinator_revoked')
                    elif link.mode in DESKTOP_MODES and not (
                            incoming_desktop_ready(self.agent) if link.incoming else
                            self.agent.desktop_clients.available()):
                        await link.close('local_gui_missing')
                    elif not link.ready.is_set() and time.monotonic() - link.created > 45:
                        await link.close('connect_timeout')
                for info in value["connections"]:
                    lease = info["lease"]
                    if lease in self.retired:
                        continue
                    link = self.links.get(lease)
                    if link:
                        try:
                            now = self.agent.device_credentials.server_now()
                            link.authorization.install(info, now)
                            link.authorization_info = info
                            if link.authorization.needs_renewal(now):
                                renewed = await asyncio.to_thread(self.agent.rpc, 'renew', lease=lease)
                                link.authorization.install(renewed, self.agent.device_credentials.server_now())
                                link.authorization_info = renewed
                                # A helper may update its signed deadline in place,
                                # but MUST NOT stop/restart a valid transparent rule.
                        except Exception as link_error:
                            from remote import Denied
                            transient_link = isinstance(link_error, (OSError, TimeoutError, asyncio.TimeoutError)) or \
                                isinstance(link_error, Denied) and link_error.status >= 500
                            if not transient_link or link.authorization.expired(self.agent.device_credentials.server_now()):
                                reason = ('coordinator_denied_' + str(link_error.status)) if isinstance(link_error, Denied) else \
                                    ('grant_expired' if transient_link else 'invalid_authorization')
                                await link.close(reason)
                            continue
                    # ICE/SDP role is NOT application direction. A target can
                    # create the offer before the controller has sent SDP;
                    # only the grant's target may accept application streams.
                    peer_offer = info.get('signalling_version') == SIGNALLING_VERSION and \
                        offerer_id(info['authorization']['claims']) == self.agent.identity
                    if info["incoming"] and link is None and lease not in self.pending and \
                            (peer_offer or info['description']):
                        asyncio.create_task(self.incoming(info))
                    elif link and link.pc.remoteDescription is None and info['description'] and lease not in self.pending:
                        asyncio.create_task(self.accept_description(link, info['description']))
            except Exception as error:
                failures += 1
                # Explicit revocation or a malformed/tampered grant fails
                # closed. For network/server failures only, preserve current
                # encrypted streams until the VERIFIED grant's hard expiry.
                from remote import Denied
                transient = isinstance(error, (OSError, TimeoutError)) or \
                    isinstance(error, Denied) and error.status >= 500
                for link in list(self.links.values()):
                    if not transient or link.authorization.expired(self.agent.device_credentials.server_now()):
                        reason = ('coordinator_denied_' + str(error.status)) if isinstance(error, Denied) else \
                            ('grant_expired' if transient else 'invalid_authorization')
                        await link.close(reason)
            connecting = bool(self.pending) or any(
                not link.ready.is_set() and not link.closed for link in self.links.values())
            await asyncio.sleep(0.35 if connecting else 1)

    async def start(self, lease, desktop_generation=None, cancelled=None):
        if desktop_generation is None:
            desktop_generation = self.agent.desktop_generation
        from wire import Denied
        for delay in (0.4, 0.8, None):
            try:
                info = await asyncio.to_thread(self.agent.rpc, "check", lease=lease)
                break
            except Exception as error:
                transient = isinstance(error, (OSError, TimeoutError, asyncio.TimeoutError)) or \
                    (isinstance(error, Denied) and error.status >= 500)
                if not transient or delay is None or (cancelled is not None and cancelled.is_set()):
                    raise
                await asyncio.sleep(delay)
        if info['mode'] in DESKTOP_MODES and (desktop_generation != self.agent.desktop_generation or
                cancelled is not None and cancelled.is_set()):
            self.retire(lease)
            raise ConnectionError('远程控制连接已取消')
        if info["incoming"]:
            raise ValueError("不是本机发起的连接")
        link = Link(self, info)
        self.links[lease] = link
        try:
            if link.offerer:
                await asyncio.wait_for(link.offer(), 28)
            if link.closed:
                raise ConnectionError('远程控制已经结束')
            await asyncio.wait_for(link.ready.wait(), 35)
            if link.closed or link.pc.connectionState != "connected" or not link.pair():
                raise ConnectionError("P2P 直连未建立")
            return link.pair()
        except BaseException as error:
            self.agent.last_p2p_failure = {'error_type': type(error).__name__,
                'connection_state': link.pc.connectionState,
                'ice_state': link.pc.iceConnectionState, 'pair': link.pair(),
                'local_candidates': [line for line in (link.pc.localDescription.sdp.splitlines()
                    if link.pc.localDescription else []) if line.startswith('a=candidate:')],
                'remote_candidates': [line for line in (link.pc.remoteDescription.sdp.splitlines()
                    if link.pc.remoteDescription else []) if line.startswith('a=candidate:')],
                'udp_diagnostics': link.udp_diagnostics()}
            await link.close()
            raise

    def open_stream(self, lease, address=None):
        front, back = socket.socketpair()
        back.setblocking(False)
        try:
            self.run(self.attach_stream(lease, back, address), timeout=22)
            front.settimeout(5)
            return front
        except BaseException:
            front.close()
            back.close()
            raise

    async def attach_stream(self, lease, sock, address):
        link = self.links.get(lease)
        if not link:
            raise ConnectionError("P2P 连接已关闭")
        return await link.open_stream(sock, address)

    async def lease_open(self, lease):
        link = self.links.get(lease)
        return link is not None and not link.closed

    async def snapshot(self):
        return [{"session_id": link.lease, "device_id": link.peer_id, "name": link.peer_name,
                 "mode": link.mode, "incoming": link.incoming,
                 "state": "p2p" if link.ready.is_set() and not link.closed and link.pc.connectionState == "connected" and link.pair() else "connecting",
                 "pair": link.pair(), "sent_bytes": link.sent, "received_bytes": link.received,
                 "encrypted": bool(link.pc.sctp and link.pc.sctp.transport.state == "connected"),
                 "streams": len(link.bridges), "networks": link.networks,
                 "authorization_epoch": link.authorization.claims['epoch'],
                 'peer_heartbeat': link.heartbeat.snapshot() if link.ready_at is not None else None,
                 'ice_offerer': link.offerer,
                 "desktop_active": link.mode in DESKTOP_MODES and any(
                     bridge.ready.is_set() and not bridge.closed for bridge in link.bridges),
                 "sctp_diagnostics": link.sctp_diagnostics(),
                 "udp_diagnostics": link.udp_diagnostics()}
                for link in list(self.links.values())]

    async def desktop_sessions(self):
        result = []
        for link in list(self.links.values()):
            if link.closed or link.mode not in DESKTOP_MODES:
                continue
            live = (link.ready.is_set() and link.pc.connectionState == 'connected' and link.pair() and
                    link.pc.sctp.transport.state == 'connected' and not link.heartbeat.expired() and
                    any(bridge.ready.is_set() and not bridge.closed for bridge in link.bridges))
            result.append({'session_id': link.lease, 'device_id': link.peer_id,
                'name': link.peer_name, 'incoming': link.incoming, 'state': 'active' if live else 'connecting'})
        return result

    async def end_desktops(self, direction, session_id=None, reason='local_stop'):
        links = [link for link in list(self.links.values()) if link.mode in DESKTOP_MODES and
                 (direction == 'all' or link.incoming == (direction == 'incoming')) and
                 (session_id is None or link.lease == session_id)]
        # Synchronous local close, remote revocation retries independently.
        await asyncio.gather(*(link.close(reason) for link in links))
        return len(links)

    async def chat_packet(self, key, packet):
        lease = self.agent.chat.lease(key)
        link = self.links.get(lease)
        if link is None or link.mode != "chat" or link.closed or not link.ready.is_set() or \
                link.pc.connectionState != "connected" or not link.pair() or \
                link.pc.sctp.transport.state != "connected" or link.chat_channel.readyState != "open":
            raise ConnectionError("加密聊天尚未就绪")
        await asyncio.to_thread(self.agent.rpc, "check", lease=lease)
        encoded = json.dumps(packet, ensure_ascii=False)
        if link.chat_channel.bufferedAmount > WINDOW or len(encoded.encode('utf8')) > 12000:
            raise ValueError("聊天发送队列已满")
        link.chat_channel.send(encoded)
        link.sent += len(encoded.encode('utf8'))

    async def chat_send(self, key, text, burn, message_id=None):
        packet = self.agent.chat.outgoing(key, text, burn, message_id)
        try:
            await self.chat_packet(key, packet)
        except BaseException:
            with self.agent.chat.lock:
                self.agent.chat.messages = [row for row in self.agent.chat.messages if row['id'] != packet['id']]
            raise

    async def chat_read(self, key, message_id):
        # Do not show a read/burn acknowledgement until the receipt was queued
        # on the reliable encrypted channel. Repeated receipts are idempotent.
        packet = self.agent.chat.read(key, message_id, commit=False)
        await self.chat_packet(key, packet)
        self.agent.chat.read(key, message_id)

    async def close_lease(self, lease):
        link = self.links.get(lease)
        if link:
            await link.close()

    async def cancel_preparation(self, lease):
        # Retire even if the server check is still in flight. The cancellation
        # event checked by start() stops its late result before allocating a
        # peer. Release retries run separately and never delay the UI worker.
        self.retire(lease)
        await self.close_lease(lease)

    async def close_all(self):
        for link in list(self.links.values()):
            await link.close()

    def close(self):
        self.poll_future.cancel()
        self.monitor_future.cancel()
        with contextlib.suppress(Exception):
            self.run(self.close_all(), 8)
        for future in list(self.releasing.values()):
            self.loop.call_soon_threadsafe(future.cancel)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=3)


def stun_binding(data, address):
    """RFC5389 binding-only reply using aioice's codec; not TURN or a relay."""
    from aioice import stun
    if not 20 <= len(data) <= 512:
        return None
    try:
        request = stun.parse_message(data)
        if request.message_method != stun.Method.BINDING or request.message_class != stun.Class.REQUEST:
            return None
        reply = stun.Message(stun.Method.BINDING, stun.Class.RESPONSE, transaction_id=request.transaction_id)
        reply.attributes["XOR-MAPPED-ADDRESS"] = address
        return bytes(reply)
    except (ValueError, KeyError):
        return None
