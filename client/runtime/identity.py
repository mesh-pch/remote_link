"""Device identity and bounded signalling; never transports application bytes."""
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

DEFAULT_NETWORKS = ["192.168.10.0/24"]
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def networks(value):
    """No default route/public/loopback networks, DNS names or shell arguments."""
    if not isinstance(value, list) or len(value) > 16:
        raise ValueError("网段需要是最多 16 项的 IPv4 CIDR 列表")
    result = []
    for item in value:
        if not isinstance(item, str) or len(item) > 18:
            raise ValueError("网段格式无效")
        net = ipaddress.ip_network(item, strict=True)
        if net.version != 4 or net.prefixlen < 16 or not any(net.subnet_of(parent) for parent in PRIVATE_NETWORKS):
            raise ValueError("实验内网只允许 /16 至 /32 的 RFC1918 私有网段")
        if str(net) not in result:
            result.append(str(net))
    return result


def subset(wanted, allowed):
    return all(any(ipaddress.ip_network(n).subnet_of(ipaddress.ip_network(a)) for a in allowed) for n in wanted)


def destination(host, port, allowed, excluded=()):
    if not isinstance(host, str) or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("内网目的地址无效")
    address = ipaddress.IPv4Address(host)
    if not any(address in ipaddress.ip_network(n) for n in allowed) or any(address in n for n in excluded):
        raise ValueError("目的地址不在本次获准的内网网段中")
    return str(address), port


def public_key(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def fingerprint(key):
    if not public_key(key):
        raise ValueError("设备公钥格式无效")
    return "SHA256:" + hashlib.sha256(bytes.fromhex(key)).hexdigest()


class Identity:
    def __init__(self, path):
        path = Path(path)
        if path.is_symlink():
            raise ValueError("设备私钥不能是符号链接")
        if not path.exists():
            key = Ed25519PrivateKey.generate()
            raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
            with path.open("xb") as file:
                os.chmod(path, 0o600)
                file.write(raw)
        if not path.is_file() or path.stat().st_mode & 0o077:
            raise ValueError("设备私钥必须是权限 0600 的普通文件")
        raw = path.read_bytes()
        if len(raw) != 32:
            raise ValueError("设备私钥无效，拒绝自动覆盖")
        self.key = Ed25519PrivateKey.from_private_bytes(raw)
        self.public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def sign(self, lease, kind, sdp):
        value = {"lease": lease, "type": kind, "sdp": sdp}
        check_description(value)
        value["signature"] = self.key.sign(payload(value)).hex()
        return value


class PeerPins:
    """Remember first-seen device identity; never silently accept a changed key."""
    def __init__(self, path):
        self.path = Path(path)
        if self.path.is_symlink():
            raise ValueError("对端身份记录不能是符号链接")
        self.values = json.loads(self.path.read_text()) if self.path.exists() else {}
        if not isinstance(self.values, dict) or any(not re.fullmatch(r"[0-9]{9}(?:[0-9]{3})?", key) or not public_key(value)
                                                     for key, value in self.values.items()):
            raise ValueError("对端身份记录无效，拒绝覆盖")
        migrated = {}
        for device_id, key in self.values.items():
            device_id = device_id[:9]
            if device_id in migrated and migrated[device_id] != key:
                raise ValueError("旧设备 ID 缩短后公钥记录冲突，拒绝覆盖")
            migrated[device_id] = key
        # Match the v3 server migration, retaining the old public-key pin.
        self.values = migrated

    def check(self, device_id, key):
        if not isinstance(device_id, str) or not re.fullmatch(r"[0-9]{9}", device_id) or not public_key(key):
            raise ValueError("对端身份无效")
        previous = self.values.get(device_id)
        if previous is not None and previous != key:
            raise ValueError("对端设备密钥已变化，拒绝连接，请核实身份")
        if previous is None:
            if len(self.values) >= 1024:
                raise ValueError("对端身份记录已满")
            updated = {**self.values, device_id: key}
            temporary = self.path.with_name(self.path.name + "-" + os.urandom(8).hex() + ".tmp")
            try:
                with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                    json.dump(updated, file)
                temporary.replace(self.path)
                self.values = updated
            finally:
                temporary.unlink(missing_ok=True)


def payload(value):
    return b"Remote-Link/P2P-SDP/v1\0" + json.dumps({k: value[k] for k in ("lease", "type", "sdp")},
                                                  sort_keys=True, separators=(",", ":")).encode()


def check_description(value):
    if not isinstance(value, dict) or not isinstance(value.get("lease"), str) or not re.fullmatch(r"[a-f0-9]{64}", value["lease"]):
        raise ValueError("无效 P2P 连接授权")
    if value.get("type") not in ("offer", "answer") or not isinstance(value.get("sdp"), str):
        raise ValueError("无效 P2P 信令")
    sdp = value["sdp"]
    if not 100 <= len(sdp) <= 12000 or "\0" in sdp:
        raise ValueError("P2P 信令长度无效")
    lines = sdp.splitlines()
    media = [line for line in lines if line.startswith("m=")]
    if len(media) != 1 or not media[0].startswith("m=application ") or "UDP/DTLS/SCTP" not in media[0]:
        raise ValueError("只允许加密的 SCTP 数据通道")
    if len([line for line in lines if re.fullmatch(r"a=fingerprint:sha-256 (?:[0-9A-F]{2}:){31}[0-9A-F]{2}", line)]) != 1:
        raise ValueError("缺少唯一的 DTLS SHA256 指纹")
    candidates = [line for line in lines if line.startswith("a=candidate:")]
    if not 1 <= len(candidates) <= 24:
        raise ValueError("ICE 候选数量无效")
    for line in candidates:
        fields = line.split()
        if len(fields) < 8 or fields[1] != "1" or fields[2].lower() != "udp" or fields[6] != "typ" or fields[7] not in ("host", "srflx", "prflx"):
            raise ValueError("禁止 TURN、中继候选和 TCP 候选")
        ip = ipaddress.ip_address(fields[4])
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or not 1024 <= int(fields[5]) <= 65535:
            raise ValueError("ICE 候选地址无效")


def verify_description(value, key, lease, kind):
    check_description(value)
    if value["lease"] != lease or value["type"] != kind or not public_key(key):
        raise ValueError("P2P 对端身份或连接授权不匹配")
    signature = value.get("signature")
    if not isinstance(signature, str) or not re.fullmatch(r"[a-f0-9]{128}", signature):
        raise ValueError("P2P 信令签名无效")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(signature), payload(value))
    except InvalidSignature:
        raise ValueError("对端签名校验失败，拒绝连接") from None
