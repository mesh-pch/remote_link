"""TLS identity tests use memory BIOs: no ports, privileged helpers or VPN edits."""
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from config import client_tls


class TLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        for name in ['trusted', 'untrusted']:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=server',
                '-addext', 'subjectAltName=DNS:server,IP:192.0.2.1',
                '-keyout', str(cls.root / (name + '.key')), '-out', str(cls.root / (name + '.crt'))],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def handshake(self, cert='trusted', host='server'):
        context = client_tls(self.root / 'trusted.crt')
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.minimum_version = ssl.TLSVersion.TLSv1_3
        server.load_cert_chain(self.root / (cert + '.crt'), self.root / (cert + '.key'))
        client_in, client_out, server_in, server_out = [ssl.MemoryBIO() for _ in range(4)]
        left = context.wrap_bio(client_in, client_out, server_hostname=host)
        right = server.wrap_bio(server_in, server_out, server_side=True)
        completed = set()
        for _ in range(30):
            for stream in [left, right]:
                try:
                    stream.do_handshake()
                    completed.add(stream)
                except ssl.SSLWantReadError:
                    pass
            if client_out.pending:
                server_in.write(client_out.read())
            if server_out.pending:
                client_in.write(server_out.read())
            if len(completed) == 2:
                self.assertEqual(left.version(), 'TLSv1.3')
                return
        self.fail('memory TLS handshake did not complete')

    def test_pinned_certificate_and_correct_identity_connect(self):
        self.handshake()
        self.handshake(host='192.0.2.1')

    def test_unknown_server_certificate_is_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.handshake(cert='untrusted')

    def test_valid_certificate_for_wrong_host_is_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.handshake(host='attacker.invalid')
