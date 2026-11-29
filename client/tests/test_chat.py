import json
import unittest
from chat import ChatHub


class ChatTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.left, self.right = ChatHub(lambda: self.now), ChatHub(lambda: self.now)
        self.key = self.left.register('a' * 64, '222222222')
        self.right.register('a' * 64, '111111111')
        self.left.connected(self.key)
        self.right.connected(self.key)

    def test_burn_starts_when_read_and_repeated_receipts_do_not_extend(self):
        packet = self.left.outgoing(self.key, 'synthetic message', True)
        self.right.receive(self.key, json.dumps(packet))
        self.now += 1000
        self.assertIsNone(self.right.snapshot()['messages'][0]['expires_in'])
        receipt = self.right.read(self.key, packet['id'])
        self.left.receive(self.key, json.dumps(receipt))
        self.now += 10
        self.left.receive(self.key, json.dumps(receipt))
        self.right.read(self.key, packet['id'])
        self.assertEqual(self.left.snapshot()['messages'][0]['expires_in'], 20)
        self.assertEqual(self.right.snapshot()['messages'][0]['expires_in'], 20)
        self.now += 20
        self.assertEqual(self.left.snapshot()['messages'], [])
        self.assertEqual(self.right.snapshot()['messages'], [])

    def test_regular_messages_are_volatile_bounded_and_cleared_on_disconnect(self):
        for _ in range(70):
            self.left.outgoing(self.key, 'unit', False)
        self.now += 10000
        self.assertEqual(len(self.left.snapshot()['messages']), 64)
        self.assertNotIn('lease', self.left.snapshot()['channels'][0])
        self.left.close(self.key)
        self.assertEqual(self.left.snapshot(), {'channels': [], 'messages': []})

    def test_optimistic_client_ids_are_validated_and_retries_are_idempotent(self):
        message_id='a'*32
        first=self.left.outgoing(self.key,'draft',True,message_id)
        self.assertEqual(first['id'],message_id)
        self.assertEqual(first,self.left.outgoing(self.key,'draft',True,message_id))
        self.assertEqual(len(self.left.snapshot()['messages']),1)
        for bad in ('','wrong','../other',42):
            with self.assertRaises(ValueError):
                self.left.outgoing(self.key,'draft',False,bad)
        for text,burn in [('changed',True),('draft',False)]:
            with self.assertRaises(ValueError):
                self.left.outgoing(self.key,text,burn,message_id)
        self.right.receive(self.key,json.dumps(first))
        with self.assertRaises(ValueError):
            self.right.outgoing(self.key,'draft',True,message_id)

    def test_unconnected_bad_packets_and_unknown_channels_are_rejected(self):
        for text in ('', 'x' * 4001, '\0bad'):
            with self.assertRaises(ValueError):
                self.left.outgoing(self.key, text, False)
        with self.assertRaises(ValueError):
            self.left.outgoing(self.key, 'ok', 1)
        for packet in ('[]', '{"op":"tcp"}', '{"op":"read","id":1}', 'x' * 12001):
            with self.assertRaises(ValueError):
                self.left.receive(self.key, packet)
        other = self.left.register('b' * 64, '333333333')
        with self.assertRaises(ValueError):
            self.left.outgoing(other, 'unit', False)
        with self.assertRaises(ValueError):
            self.left.receive('unknown', '{"op":"read","id":"' + 'a'*32 + '"}')

    def test_receipts_cannot_read_another_channel_or_send_failure_start_burn(self):
        packet = self.left.outgoing(self.key, 'unit', True)
        self.right.receive(self.key, json.dumps(packet))
        self.right.read(self.key, packet['id'], commit=False)
        self.assertFalse(self.right.snapshot()['messages'][0]['read'])
        other = self.left.register('b' * 64, '333333333')
        self.left.connected(other)
        self.left.receive(other, json.dumps({'op': 'read', 'id': packet['id']}))
        self.assertFalse(self.left.snapshot()['messages'][0]['read'])
        with self.assertRaises(ValueError):
            self.right.receive(self.key, json.dumps(packet))
