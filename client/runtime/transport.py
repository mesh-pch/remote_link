"""Linux real-host test sockets. Never falls back to an unbound/VPN socket."""
import http.client
import base64
import json
import socket
import sys
from pathlib import Path

from config import client_tls, interface, load


class PhysicalTransport:
    def __init__(self, configuration):
        self.server_ip = configuration['server_ip']
        self.interface = interface(self.server_ip)
        self.context = client_tls(Path(configuration['directory']) / 'ca.crt')
        from egress import OwnSocketEgress
        self.egress = OwnSocketEgress(Path(configuration['directory']) / 'state')
        self.authorize = None
        self.verify_account = None

    def socket(self, kind, destination=None):
        if kind not in ('tcp', 'udp'):
            raise ValueError('只允许 TCP 或 UDP 测试 socket')
        stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == 'tcp' else socket.SOCK_DGRAM)
        try:
            stream.settimeout(12)
            name = self.interface['name'].encode('ascii') + b'\0'
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name)
            if stream.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 256).rstrip(b'\0') != name[:-1]:
                raise OSError('网卡绑定未生效，拒绝继续')
            stream.bind((self.interface['host'], 0))
            if getattr(self, 'egress', None) is not None:
                self.egress.prepare(stream, self.interface, kind, destination)
            if kind == 'tcp':
                if destination is None:
                    raise ValueError('TCP 必须指定目的地址')
                stream.connect(destination)
            return stream
        except BaseException:
            stream.close()
            raise

    def secure(self, port):
        if port not in (32117, 32118):
            raise ValueError('拒绝非本项目控制端口')
        raw = self.socket('tcp', (self.server_ip, port))
        try:
            return self.context.wrap_socket(raw, server_hostname=self.server_ip)
        except BaseException:
            raw.close()
            raise

    def request(self, method, path, body=None, token=None):
        data = b'' if body is None else json.dumps(body).encode()
        if len(data) > 8192:
            raise ValueError('请求体过大')
        if method not in ('GET', 'POST', 'DELETE') or not path.startswith('/v1/') and path != '/health':
            raise ValueError('测试账户请求路径无效')
        if any(c in path for c in ('\r', '\n', ' ')) or token is not None and any(c in token for c in ('\r', '\n')):
            raise ValueError('请求内容无效')
        headers = [f'{method} {path} HTTP/1.1', f'Host: {self.server_ip}:32117',
                   'Connection: close', 'Content-Type: application/json', f'Content-Length: {len(data)}']
        if token is not None:
            headers.append('Authorization: Bearer ' + token)
        if path != '/health' and path != '/v1/register':
            if self.authorize is None:
                raise ValueError('账户业务请求缺少已登记设备的私钥证明')
            proof = self.authorize(method, path, data, token)
            headers.append('X-Remote-Link-Proof: ' + base64.b64encode(
                json.dumps(proof, separators=(',', ':')).encode()).decode('ascii'))
        with self.secure(32117) as stream:
            version = stream.version()
            stream.sendall(('\r\n'.join(headers) + '\r\n\r\n').encode() + data)
            response = http.client.HTTPResponse(stream)
            try:
                response.begin()
                payload = response.read(1048577)
                if len(payload) > 1048576:
                    raise ValueError('响应过大')
                value = json.loads(payload)
                if response.status == 200 and self.verify_account is not None:
                    self.verify_account(value)
                return response.status, value, version
            finally:
                response.close()


if __name__ == '__main__':
    try:
        transport = PhysicalTransport(load(sys.argv[1]))
        status, value, version = transport.request('GET', '/health')
        print(json.dumps({'status': status, 'tls': version, 'nic': transport.interface, 'health': value}))
    except (OSError, ValueError, KeyError, IndexError):
        print('[REAL] 物理网卡连接或服务器证书校验失败；禁止借用 VPN', file=sys.stderr)
        sys.exit(1)
