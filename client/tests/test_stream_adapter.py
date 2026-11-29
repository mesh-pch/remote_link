"""Socketpair-only backpressure regressions. No live devices or listeners."""
import socket
import ssl
import threading
import unittest
from unittest.mock import Mock, patch
from stream_adapter import bridge_tcp, BUFFER_LIMIT, _Direction


class StreamAdapterTests(unittest.TestCase):
    def setUp(self):
        self.source, self.left = socket.socketpair()
        self.right, self.target = socket.socketpair()
        self.sockets = (self.source, self.left, self.right, self.target)
        for stream in self.sockets:
            stream.settimeout(6)
        self.right.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        self.target.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.stop = threading.Event()
        self.done = threading.Event()
        self.reason = None
        def adapt():
            self.reason = bridge_tcp(self.left, self.right, self.stop)
            self.done.set()
        self.worker = threading.Thread(target=adapt, daemon=True)
        self.senders = []

    def tearDown(self):
        self.stop.set()
        if self.worker.ident:
            self.worker.join(1)
        for stream in self.sockets:
            stream.close()
        for worker in self.senders:
            worker.join(1)

    def produce(self, stream, data):
        def send():
            try:
                stream.sendall(data)
                stream.shutdown(socket.SHUT_WR)
            except OSError:
                pass  # cancellation tests intentionally close the producer
        worker = threading.Thread(target=send, daemon=True)
        self.senders.append(worker)
        worker.start()

    def test_two_second_backpressure_preserves_bytes_and_reverse_input(self):
        self.worker.start()
        payload = bytes(range(256)) * 4096
        self.produce(self.source, payload)
        self.assertFalse(self.done.wait(2.5), 'temporary congestion must not end the session')
        # The forward buffer is full. Reverse key/control traffic still flows.
        self.target.sendall(b'reverse-input')
        self.source.settimeout(1)
        self.assertEqual(self.source.recv(64), b'reverse-input')
        received = bytearray()
        while data := self.target.recv(65536):
            received.extend(data)
        self.assertEqual(received, payload)
        # Forward FIN is not full close: send a final response after it.
        self.target.sendall(b'after-fin')
        self.target.shutdown(socket.SHUT_WR)
        self.assertEqual(self.source.recv(64), b'after-fin')
        self.assertEqual(self.source.recv(64), b'')
        self.assertTrue(self.done.wait(1))
        self.assertEqual(self.reason, 'local_stream_eof')

    def test_both_sides_can_send_large_payloads_at_the_same_time(self):
        self.worker.start()
        first, second = b'a' * 1048576, b'b' * 1048576
        self.produce(self.source, first)
        self.produce(self.target, second)
        received = [bytearray(), bytearray()]
        def consume(stream, result):
            while data := stream.recv(65536):
                result.extend(data)
        readers = [threading.Thread(target=consume, args=(self.target, received[0])),
                   threading.Thread(target=consume, args=(self.source, received[1]))]
        for worker in readers: worker.start()
        for worker in readers: worker.join(5)
        self.assertFalse(any(worker.is_alive() for worker in readers))
        self.assertEqual(received, [first, second])
        self.assertTrue(self.done.wait(1))
        self.assertEqual(self.reason, 'local_stream_eof')

    def test_cancel_interrupts_blocked_write_without_waiting_for_stall_deadline(self):
        self.worker.start()
        self.produce(self.source, b'x' * 1048576)
        self.assertFalse(self.done.wait(.1))
        self.stop.set()
        self.assertTrue(self.done.wait(1))
        self.assertEqual(self.reason, 'local_stream_cancelled')

    def test_stall_deadline_bounds_queued_data_but_not_idle_connections(self):
        with patch('stream_adapter.STALL_SECONDS', .15):
            self.worker.start()
            self.assertFalse(self.done.wait(.5), 'idle is not a stalled write')
            self.produce(self.source, b'x' * 1048576)
            self.assertTrue(self.done.wait(2))
        self.assertEqual(self.reason, 'local_stream_stalled')

    def test_buffer_limit_is_enforced_per_direction(self):
        self.left.setblocking(False)
        direction = _Direction(self.left, self.right)
        self.source.sendall(b'x' * (BUFFER_LIMIT + 16384))
        while direction.queued() < BUFFER_LIMIT:
            direction.read()
        self.assertEqual(direction.queued(), BUFFER_LIMIT)
        self.assertIsNotNone(direction.stalled_at)

    def test_socket_timeout_settings_are_restored(self):
        self.left.settimeout(3)
        self.right.settimeout(5)
        self.stop.set()
        self.worker.start()
        self.assertTrue(self.done.wait(1))
        self.assertEqual((self.left.gettimeout(), self.right.gettimeout()), (3, 5))

    def test_tls_retry_keeps_original_bytes_while_reverse_reads_continue(self):
        target = Mock()
        target.send.side_effect = [ssl.SSLWantReadError(), ssl.SSLWantWriteError(), 2, 2, 4]
        direction = _Direction(self.left, target)
        direction.buffer.extend(b'abcd')
        direction.write()
        self.assertTrue(direction.write_wants_read)
        direction.buffer.extend(b'efgh')
        direction.write()
        self.assertFalse(direction.write_wants_read)
        direction.write()
        direction.write()
        direction.write()
        self.assertEqual([call.args[0] for call in target.send.call_args_list],
                         [b'abcd', b'abcd', b'abcd', b'cd', b'efgh'])
        self.assertEqual(direction.queued(), 0)
        self.assertIsNone(direction.stalled_at)

    def test_tls_read_readiness_can_switch_without_losing_state(self):
        source = Mock()
        source.recv.side_effect = [ssl.SSLWantWriteError(), ssl.SSLWantReadError(), b'ab', b'']
        direction = _Direction(source, self.right)
        direction.read()
        self.assertTrue(direction.read_wants_write)
        direction.read()
        self.assertFalse(direction.read_wants_write)
        direction.read()
        direction.read()
        self.assertEqual(direction.buffer, b'ab')
        self.assertFalse(direction.read_open)

    def test_closed_peer_returns_only_fixed_error(self):
        self.target.close()
        self.source.sendall(b'not-a-log-message')
        self.worker.start()
        self.assertTrue(self.done.wait(2))
        self.assertEqual(self.reason, 'local_stream_error')


if __name__ == '__main__':
    unittest.main()
