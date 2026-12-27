"""Bounded, owner-only shutdown evidence; never records keys or payloads.

Keep desktop evidence when an automatic LAN retry subsequently ends. Entries
are memory-only and are not a claim to diagnose crashes after agent restart.
"""
import collections
import hashlib
import math
import re
import threading
import time

MODES = frozenset(('desktop', 'desktop-view', 'chat', 'ssh', 'web', 'lan'))
REASONS = frozenset(('local_stop', 'peer_end', 'invalid_peer_heartbeat',
    'peer_marker_closed', 'transport_failed', 'transport_closed', 'transport_disconnected',
    'grant_expired', 'peer_heartbeat_timeout', 'desktop_start_timeout', 'local_gui_missing',
    'peer_marker_not_open', 'peer_watch_failed', 'invalid_remote_description',
    'coordinator_revoked', 'connect_timeout', 'invalid_authorization',
    'viewer_cleanup', 'viewer_closed', 'viewer_signal', 'viewer_failed',
    'local_stream_eof', 'local_stream_stalled', 'local_stream_cancelled', 'local_stream_error',
    'stream_peer_eof', 'stream_peer_close', 'stream_protocol_error',
    'stream_local_eof', 'stream_local_io'))
STATES = frozenset(('new', 'connecting', 'checking', 'connected', 'completed',
                    'disconnected', 'failed', 'closed'))


class CloseHistory:
    def __init__(self):
        self.lock = threading.Lock()
        self.recent = collections.deque(maxlen=32)
        self.by_mode = {}

    def record(self, lease, details):
        if not isinstance(details, dict):
            return
        mode = details.get('mode')
        if not isinstance(mode, str) or mode not in MODES:
            return
        reason = details.get('reason')
        if not isinstance(reason, str) or len(reason) > 64 or not (reason in REASONS or
                re.fullmatch(r'coordinator_denied_[1-5][0-9]{2}', reason)):
            reason = 'unknown'
        row = {'mode': mode, 'reason': reason, 'at': int(time.time())}
        if isinstance(lease, str) and lease.isascii() and 1 <= len(lease) <= 128:
            # Do not return an authorization handle/capability itself.
            row['session_fingerprint'] = hashlib.sha256(lease.encode()).hexdigest()[:16]
        if type(details.get('incoming')) is bool:
            row['incoming'] = details['incoming']
        for key in ('authorization_epoch', 'return_code'):
            value = details.get(key)
            if type(value) is int and (0 <= value <= 2**31 if key == 'authorization_epoch' else -128 <= value <= 255):
                row[key] = value
        age = details.get('heartbeat_age_seconds')
        if type(age) in (int, float) and 0 <= age <= 86400 and math.isfinite(age):
            row['heartbeat_age_seconds'] = age
        rtt = details.get('heartbeat_rtt_ms')
        if type(rtt) in (int, float) and 0 <= rtt <= 86400000 and math.isfinite(rtt):
            row['heartbeat_rtt_ms'] = rtt
        for key in ('heartbeat_pings', 'heartbeat_replies', 'marker_buffered_bytes',
                    'sent_bytes', 'received_bytes'):
            value = details.get(key)
            if type(value) is int and 0 <= value < 2**63:
                row[key] = value
        for key in ('connection_state', 'ice_state'):
            value = details.get(key)
            if isinstance(value, str) and value in STATES:
                row[key] = value
        with self.lock:
            self.recent.append(row)
            self.by_mode[mode] = row

    def snapshot(self):
        with self.lock:
            return {'recent': [dict(row) for row in self.recent],
                    'last_by_mode': {mode: dict(row) for mode, row in self.by_mode.items()}}


def history(agent):
    value = getattr(agent, 'close_history', None)
    if not isinstance(value, CloseHistory):
        value = agent.close_history = CloseHistory()
    return value
