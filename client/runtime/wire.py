"""Bounded wire framing and validation. Vendored in each independent project."""
import base64
import json
import os
import re
import secrets
import struct
import time
from pathlib import Path

NODES = ("pc1", "pc2", "pc3")  # Default isolated test enrollment only.
DESKTOP_MODES = ("desktop", "desktop-view")
PORTS = {"desktop": 5900, "desktop-view": 5901, "ssh": 2222, "web": 8091, "lan": None, "chat": None}
MAX_FRAME = 131072
LOCAL_FRAME = 8192
CODE_SECONDS = 600

class Denied(Exception):
    def __init__(self, status, message, attack=False, registration_required=False):
        self.status, self.message = status, message
        self.attack = attack
        self.registration_required = registration_required

def require(condition, message="未获授权", status=403):
    if not condition:
        raise Denied(status, message)

def exact(stream, count, deadline=None):
    result = b""
    while len(result) < count:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('message deadline exceeded')
            stream.settimeout(remaining)
        data = stream.recv(count - len(result))
        if not data:
            raise ConnectionError("channel closed")
        result += data
    return result

def receive(stream):
    deadline = time.monotonic() + 5
    size = struct.unpack("!I", exact(stream, 4, deadline))[0]
    require(0 < size <= MAX_FRAME, "消息过大", 413)
    value = json.loads(exact(stream, size, deadline))
    require(isinstance(value, dict), "消息格式错误", 400)
    return value

def send(stream, value):
    body = json.dumps(value, ensure_ascii=False).encode()
    require(len(body) <= MAX_FRAME, "消息过大", 413)
    stream.sendall(struct.pack("!I", len(body)) + body)

def valid_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]{40,100}(?: [A-Za-z0-9_-]{1,40})?", value):
        return False
    try:
        raw = base64.b64decode(value.split()[1], validate=True)
        return len(raw) == 51 and raw[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
    except ValueError:
        return False

def private_write(path, body):
    path = Path(path)
    require(not path.is_symlink(), "拒绝符号链接状态文件", 500)
    temporary = path.with_name(path.name + "-" + secrets.token_hex(8) + ".tmp")
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
        output.write(body)
    temporary.replace(path)
