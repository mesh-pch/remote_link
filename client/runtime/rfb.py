"""Bounded RFB test reader. Only requests pixels inside the owned test patch."""
import struct
from remote import exact


class RFB:
    def __init__(self, stream, cursors=False):
        self.stream = stream
        self.cursors = cursors
        self.cursor_shape = None
        self.cursor_position = None
        self.cursor_updates = 0
        if not exact(stream, 12).startswith(b'RFB 003.'):
            raise ValueError('not RFB')
        stream.sendall(b'RFB 003.008\n')
        count = exact(stream, 1)[0]
        if count == 0 or count > 16 or 1 not in exact(stream, count):
            raise ValueError('unexpected owner-only RFB security')
        stream.sendall(b'\x01')
        if struct.unpack('!I', exact(stream, 4))[0]:
            raise ValueError('RFB authorization failed')
        stream.sendall(b'\x01')
        init = exact(stream, 24)
        self.width, self.height = struct.unpack('!HH', init[:4])
        size = struct.unpack('!I', init[-4:])[0]
        if not 0 < self.width <= 8192 or not 0 < self.height <= 8192 or size > 4096:
            raise ValueError('RFB initialization too large')
        exact(stream, size)  # desktop name is not stored/logged
        pixels = struct.pack('!BBBBHHHBBB3x', 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        stream.sendall(b'\0\0\0\0' + pixels)
        encodings = [0, -239, -225] if cursors else [0]
        stream.sendall(struct.pack('!BBH', 2, 0, len(encodings)) +
                       b''.join(struct.pack('!i', value) for value in encodings))

    def pointer(self, x, y, down=False):
        if not 0 <= x < self.width or not 0 <= y < self.height:
            raise ValueError('pointer outside test display')
        self.stream.sendall(struct.pack('!BBHH', 5, int(down), x, y))

    def text(self, value):
        if not value.isascii() or len(value) > 64:
            raise ValueError('only bounded synthetic test keys')
        for char in value:
            for down in (1, 0):
                self.stream.sendall(struct.pack('!BBHI', 4, down, 0, ord(char)))

    def clipboard(self, marker):
        data = marker.encode('ascii')
        if not data.startswith(b'rl-test-') or len(data) > 128:
            raise ValueError('only synthetic clipboard markers')
        self.stream.sendall(struct.pack('!B3xI', 6, len(data)) + data)

    def update(self, rectangle=(120, 120, 40, 40), incremental=False):
        x, y, width, height = rectangle
        if width > 64 or height > 64 or x < 0 or y < 0 or x + width > self.width or y + height > self.height:
            raise ValueError('capture is limited to the owned test patch')
        self.stream.sendall(struct.pack('!BBHHHH', 3, int(incremental), x, y, width, height))
        for _ in range(16):
            kind = exact(self.stream, 1)[0]
            if kind == 2:
                continue
            if kind == 3:
                self.cut_text()
                continue
            if kind != 0:
                raise ValueError('unexpected RFB message')
            count = struct.unpack('!xH', exact(self.stream, 3))[0]
            if count > 32:
                raise ValueError('too many rectangles')
            pixels = bytearray()
            for _ in range(count):
                left, top, w, h, encoding = struct.unpack('!HHHHi', exact(self.stream, 12))
                if self.cursors and encoding == -239:
                    if w > 256 or h > 256 or ((w and h) and (left >= w or top >= h)):
                        raise ValueError('invalid bounded cursor shape')
                    data = exact(self.stream, w * h * 4)
                    mask = exact(self.stream, ((w + 7) // 8) * h)
                    self.cursor_shape = (left, top, w, h, data, mask)
                    self.cursor_updates += 1
                    continue
                if self.cursors and encoding == -225:
                    if w or h or left >= self.width or top >= self.height:
                        raise ValueError('invalid cursor position')
                    self.cursor_position = (left, top)
                    continue
                if encoding != 0 or not (x <= left and y <= top and left+w <= x+width and top+h <= y+height):
                    raise ValueError('refusing pixels outside owned probe window')
                pixels += exact(self.stream, w*h*4)
            return bytes(pixels)
        raise ValueError('frame update not received')

    def cut_text(self):
        size = struct.unpack('!3xI', exact(self.stream, 7))[0]
        if size > 262144:
            raise ValueError('clipboard too large')
        return exact(self.stream, size)

    def clipboard_matches(self, marker):
        for _ in range(8):
            kind = exact(self.stream, 1)[0]
            if kind == 2:
                continue
            if kind != 3:
                raise ValueError('unexpected clipboard message')
            if self.cut_text() == marker.encode('ascii'):
                return True
        return False
