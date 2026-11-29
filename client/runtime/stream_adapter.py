"""Bounded, full-duplex local socket forwarding for authenticated P2P streams.

Backpressure is not EOF. A slow picture consumer must not block reverse input
or tear down an otherwise live connection after a two-second sendall timeout.
Peer liveness and authorization remain the responsibility of the P2P layer.
"""
import select
import socket
import ssl
import time

BUFFER_LIMIT = 65536
CHUNK = 16384
POLL_SECONDS = 0.25
STALL_SECONDS = 30.0


class _Direction:
    def __init__(self, source, target):
        self.source, self.target = source, target
        self.buffer = bytearray()
        self.pending = b''
        self.read_open = self.write_open = True
        self.read_wants_write = self.write_wants_read = False
        self.stalled_at = None

    def queued(self):
        return len(self.buffer) + len(self.pending)

    def read(self):
        try:
            data = self.source.recv(min(CHUNK, BUFFER_LIMIT - self.queued()))
        except ssl.SSLWantWriteError:
            self.read_wants_write = True
            return
        except (ssl.SSLWantReadError, BlockingIOError, InterruptedError):
            self.read_wants_write = False
            return
        self.read_wants_write = False
        if not data:
            self.read_open = False
            return
        if not self.queued():
            self.stalled_at = time.monotonic()
        self.buffer.extend(data)

    def write(self):
        if not self.pending:
            self.pending = bytes(self.buffer)
            self.buffer.clear()
        try:
            # Retain the SAME bytes on SSLWant*; do not retry an SSL write
            # with a buffer enlarged by a subsequent recv.
            count = self.target.send(self.pending)
        except ssl.SSLWantReadError:
            self.write_wants_read = True
            return
        except (ssl.SSLWantWriteError, BlockingIOError, InterruptedError):
            self.write_wants_read = False
            return
        if count <= 0:
            raise ConnectionError('local stream closed')
        self.write_wants_read = False
        self.pending = self.pending[count:]
        self.stalled_at = time.monotonic() if self.queued() else None


def bridge_tcp(left, right, closed):
    """Return a fixed diagnostic reason; never return payloads or exceptions.

    At most 64 KiB per direction, no unbounded queues or worker threads.
    Idle streams have no timeout. Pending writes have a bounded no-progress
    deadline, while cancellation/revocation still interrupts the next poll.
    FIN is forwarded only AFTER its buffered bytes, preserving half-closes.
    """
    directions = (_Direction(left, right), _Direction(right, left))
    previous = ((left, left.gettimeout()), (right, right.gettimeout()))
    try:
        left.setblocking(False)
        right.setblocking(False)
        while not closed.is_set():
            now = time.monotonic()
            for direction in directions:
                if not direction.read_open and not direction.queued() and direction.write_open:
                    direction.target.shutdown(socket.SHUT_WR)
                    direction.write_open = False
                if direction.stalled_at is not None and now - direction.stalled_at >= STALL_SECONDS:
                    return 'local_stream_stalled'
            if not any(direction.write_open for direction in directions):
                return 'local_stream_eof'

            reads, writes, buffered = set(), set(), set()
            for direction in directions:
                if direction.read_open and direction.queued() < BUFFER_LIMIT:
                    (writes if direction.read_wants_write else reads).add(direction.source)
                    if not direction.read_wants_write and isinstance(direction.source, ssl.SSLSocket) and direction.source.pending():
                        buffered.add(direction.source)
                if direction.queued():
                    (reads if direction.write_wants_read else writes).add(direction.target)
            readable, writable, _ = select.select(list(reads), list(writes), [],
                                                    0 if buffered else POLL_SECONDS)
            readable = set(readable) | buffered
            writable = set(writable)
            for direction in directions:
                if direction.queued() and direction.target in (readable if direction.write_wants_read else writable):
                    direction.write()
                if direction.read_open and direction.queued() < BUFFER_LIMIT and \
                        direction.source in (writable if direction.read_wants_write else readable):
                    direction.read()
        return 'local_stream_cancelled'
    except (OSError, ValueError):
        return 'local_stream_error'
    finally:
        for stream, timeout in previous:
            try:
                stream.settimeout(timeout)
            except OSError:
                pass
