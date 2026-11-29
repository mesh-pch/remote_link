"""Volatile P2P text chats. No message database, file or server content API."""
import hashlib
import json
import re
import secrets
import threading
import time


class ChatHub:
    def __init__(self, clock=time.monotonic):
        self.clock, self.lock = clock, threading.RLock()
        self.channels, self.messages = {}, []

    def register(self, lease, peer):
        with self.lock:
            key = hashlib.sha256(lease.encode()).hexdigest()[:24]
            self.channels[key] = {"chat_id": key, "lease": lease, "device_id": peer, "connected": False}
            return key

    def connected(self, key):
        with self.lock:
            self.channels[key]["connected"] = True

    def close(self, key):
        with self.lock:
            self.channels.pop(key, None)
            self.messages = [row for row in self.messages if row['chat_id'] != key]

    def append(self, key, packet, outgoing):
        if key not in self.channels or not self.channels[key]['connected']:
            raise ValueError("聊天尚未直连")
        text, message_id, burn = packet.get('text'), packet.get('id'), packet.get('burn_seconds')
        if not isinstance(text, str) or not text.strip() or len(text.encode('utf8')) > 4000 or \
                any(ord(c) < 32 and c not in '\n\r\t' for c in text) or \
                not isinstance(message_id, str) or not re.fullmatch(r'[a-f0-9]{32}', message_id) or \
                (burn is not None and (type(burn) is not int or burn != 30)):
            raise ValueError("聊天消息格式或长度无效")
        if any(row['id'] == message_id and row['chat_id'] == key for row in self.messages):
            raise ValueError("重复聊天消息")
        if len(self.messages) >= 64:
            self.messages.pop(0)
        self.messages.append({'chat_id': key, 'id': message_id, 'text': text,
            'outgoing': outgoing, 'read': False, 'burn_seconds': burn, 'expires': None})

    def outgoing(self, key, text, burn, message_id=None):
        with self.lock:
            if message_id is not None and (not isinstance(message_id,str) or
                    not re.fullmatch(r'[a-f0-9]{32}',message_id)):
                raise ValueError('聊天消息标识无效')
            packet = {'op': 'message', 'id': message_id or secrets.token_hex(16), 'text': text,
                      'burn_seconds': 30 if burn is True else None}
            if type(burn) is not bool:
                raise ValueError('阅后即焚参数无效')
            # UI-generated IDs survive a retry; never append a second bubble
            # or permit an existing message ID to change content/ownership.
            for row in self.messages:
                if row['chat_id']==key and row['id']==packet['id']:
                    if not row['outgoing'] or row['text']!=text or row['burn_seconds']!=packet['burn_seconds']:
                        raise ValueError('聊天消息标识冲突')
                    return packet
            self.append(key, packet, True)
            return packet

    def receive(self, key, encoded):
        if not isinstance(encoded, str) or len(encoded.encode('utf8')) > 12000:
            raise ValueError('聊天消息过大')
        packet = json.loads(encoded)
        if not isinstance(packet, dict):
            raise ValueError('聊天消息格式无效')
        with self.lock:
            if key not in self.channels or not self.channels[key]['connected']:
                raise ValueError('聊天尚未直连')
            if packet.get('op') == 'message':
                self.append(key, packet, False)
            elif packet.get('op') == 'read':
                if not isinstance(packet.get('id'), str) or not re.fullmatch(r'[a-f0-9]{32}', packet['id']):
                    raise ValueError('已读回执无效')
                for row in self.messages:
                    if row['chat_id'] == key and row['id'] == packet.get('id') and row['outgoing']:
                        self.mark_read(row)
                        break
            else:
                raise ValueError('聊天操作无效')

    def mark_read(self, row):
        # Repeated receipts cannot extend the original expiry.
        if not row['read']:
            row['read'] = True
            if row['burn_seconds'] is not None:
                row['expires'] = self.clock() + row['burn_seconds']

    def read(self, key, message_id, commit=True):
        with self.lock:
            for row in self.messages:
                if row['chat_id'] == key and row['id'] == message_id and not row['outgoing']:
                    if commit:
                        self.mark_read(row)
                    return {'op': 'read', 'id': message_id}
        raise ValueError('聊天消息不存在')

    def snapshot(self):
        with self.lock:
            now = self.clock()
            self.messages = [row for row in self.messages if row['expires'] is None or row['expires'] > now]
            return {'channels': [{k: v for k, v in channel.items() if k != 'lease'}
                                 for channel in self.channels.values()],
                    'messages': [{k: v for k, v in row.items() if k != 'expires'} |
                        {'expires_in': None if row['expires'] is None else max(0, int(row['expires'] - now))}
                        for row in self.messages]}

    def lease(self, key):
        with self.lock:
            return self.channels[key]['lease']
