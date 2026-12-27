"""Bounded liveness for authenticated desktop sessions, without server traffic."""
import re
import secrets
import threading
import time

HEARTBEAT_INTERVAL = 2.0
# Bounded peer liveness that survives brief WAN/Wi-Fi packet loss and
# aiortc SCTP T3-rtx backoff when carrying bulk desktop frames, without leaving
# a dead NAT mapping hanging silently for half a minute.
HEARTBEAT_TIMEOUT = 20.0
# A verified peer may choose session parameters before opening a desktop
# stream. Still bounded; native UI heartbeats retain their 10s limit.
DESKTOP_START_TIMEOUT = 120.0
UI_TIMEOUT = 10.0


class Heartbeat:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.last_reply = clock()
        self.nonce = None
        self.sent_at = None
        self.pings, self.replies, self.last_rtt_ms = 0, 0, None

    def ping(self):
        if self.nonce is None:
            self.nonce = secrets.token_hex(8)
            self.sent_at = self.clock()
        self.pings = min(self.pings + 1, 2**63 - 1)
        return {'op': 'ping', 'nonce': self.nonce}

    def receive(self, value):
        if not isinstance(value, dict) or set(value) != {'op', 'nonce'} or \
                value['op'] not in ('ping', 'pong') or \
                not isinstance(value['nonce'], str) or not re.fullmatch(r'[a-f0-9]{16}', value['nonce']):
            raise ValueError('心跳消息无效')
        if value['op'] == 'ping':
            return {'op': 'pong', 'nonce': value['nonce']}
        # A delayed/duplicated pong cannot keep a dead peer alive.
        if self.nonce is not None and value['nonce'] == self.nonce:
            self.last_reply = self.clock()
            self.last_rtt_ms = round(max(0, self.last_reply - self.sent_at) * 1000, 1)
            self.replies = min(self.replies + 1, 2**63 - 1)
            self.nonce = None
            self.sent_at = None
        return None

    def snapshot(self):
        # Owner-only metadata: do not expose the random challenge or messages.
        return {'interval_seconds': HEARTBEAT_INTERVAL, 'timeout_seconds': HEARTBEAT_TIMEOUT,
                'reply_age_seconds': round(max(0, self.clock() - self.last_reply), 2),
                'pings': self.pings, 'replies': self.replies, 'rtt_ms': self.last_rtt_ms}

    def expired(self):
        return self.clock() - self.last_reply >= HEARTBEAT_TIMEOUT


class DesktopClients:
    """Only authenticated local UI instances may extend desktop availability."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.clients = {}
        self.closed = {}
        self.lock = threading.Lock()

    @staticmethod
    def validate(client_id):
        if not isinstance(client_id, str) or not re.fullmatch(r'[a-f0-9]{32}', client_id):
            raise ValueError('本机窗口标识无效')

    def prune(self):
        now = self.clock()
        self.clients = {key: seen for key, seen in self.clients.items() if now - seen < UI_TIMEOUT}
        self.closed = {key: until for key, until in self.closed.items() if until > now}

    def touch(self, client_id):
        self.validate(client_id)
        with self.lock:
            self.prune()
            if client_id in self.closed:
                raise ValueError('本机窗口已经关闭')
            if client_id not in self.clients and len(self.clients) >= 8:
                raise ValueError('本机窗口数量超过限制')
            self.clients[client_id] = self.clock()

    def close(self, client_id):
        self.validate(client_id)
        with self.lock:
            self.prune()
            self.clients.pop(client_id, None)
            self.closed[client_id] = self.clock() + 2 * UI_TIMEOUT
            if len(self.closed) > 64:
                del self.closed[next(iter(self.closed))]
            return not self.clients

    def available(self):
        with self.lock:
            self.prune()
            # A fresh/restarted background agent cannot accept desktop control
            # before a logged-in native window is present to show its status.
            return bool(self.clients)

    def reset(self):
        with self.lock:
            self.clients.clear()
