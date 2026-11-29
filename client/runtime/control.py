"""Owner-only real-host test control, not a public product API."""
import json
import socket
import struct
import os
import sys
from pathlib import Path

from remote import receive, send


def request(directory, value):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(65)
        stream.connect(str(Path(directory) / 'state/control.sock'))
        _pid, uid, _gid = struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != os.getuid():
            raise PermissionError('本机代理不是当前用户')
        send(stream, value)
        # RPC read framing permits a 55s P2P connect before the response.
        header = stream.recv(4, socket.MSG_WAITALL)
        if len(header) != 4:
            raise ConnectionError('本机代理已关闭')
        size = struct.unpack('!I', header)[0]
        if not 0 < size <= 131072:
            raise ValueError('响应长度无效')
        body = bytearray()
        while len(body) < size:
            data = stream.recv(size - len(body))
            if not data:
                raise ConnectionError('本机代理已关闭')
            body += data
        return json.loads(body)


if __name__ == '__main__':
    value = request(sys.argv[1], json.loads(sys.argv[2]))
    if 'code' in value:
        raise ValueError('禁止把一次性验证码打印到命令日志')
    print(json.dumps(value, ensure_ascii=False))
    sys.exit(0 if value.get('ok') else 1)
