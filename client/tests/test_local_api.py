"""HTTP exception mapping without opening listeners or using real accounts."""
import asyncio
import io
import json
import unittest
from email.message import Message
from unittest.mock import Mock
from remote import Denied, local_handler


class LocalApiTests(unittest.TestCase):
    def handler(self, error):
        agent = Mock()
        agent.connect.side_effect = error
        handler = local_handler(agent).__new__(local_handler(agent))
        handler.command, handler.path = 'POST', '/v1/lab/connect'
        body = json.dumps({'device_id': '123456789', 'mode': 'desktop'}).encode()
        handler.headers = Message()
        for name, value in [('Host', '127.0.0.1:32119'), ('Authorization', 'Bearer unit-memory-token'),
                            ('Content-Type', 'application/json'), ('Content-Length', str(len(body)))]:
            handler.headers[name] = value
        handler.rfile, handler.wfile, handler.connection = io.BytesIO(body), io.BytesIO(), Mock()
        handler.send_response, handler.send_header, handler.end_headers = Mock(), Mock(), Mock()
        handler.handle_api()
        return handler

    def test_python310_asyncio_timeout_returns_json_instead_of_dropping_http(self):
        handler = self.handler(asyncio.TimeoutError('private-unit-info'))
        handler.send_response.assert_called_once_with(504)
        error = json.loads(handler.wfile.getvalue())['error']
        self.assertIn('加密连接', error)
        self.assertNotIn('P2P', error)
        self.assertNotIn('证书', error)
        self.assertNotIn('private-unit', error)

    def test_authorization_and_capture_recovery_errors_keep_their_status(self):
        for status in (401, 403, 503):
            handler = self.handler(Denied(status, 'unit-safe-error'))
            handler.send_response.assert_called_once_with(status)
            self.assertEqual(json.loads(handler.wfile.getvalue()), {'error': 'unit-safe-error'})

    def test_io_failure_does_not_expose_private_exception(self):
        handler = self.handler(OSError('private-unit-path-cookie'))
        handler.send_response.assert_called_once_with(502)
        self.assertNotIn('cookie', handler.wfile.getvalue().decode())

    def test_unauthenticated_rotate_and_chat_are_rejected(self):
        for path, body in (('/v1/lab/rotate-code', {}), ('/v1/lab/chat-send', {'chat_id': 'c', 'text': 'hi', 'burn': False})):
            agent = Mock()
            agent.is_guest.return_value = False
            agent.local_account.side_effect = Denied(401, '需要登录')
            handler = local_handler(agent).__new__(local_handler(agent))
            handler.command, handler.path = 'POST', path
            raw = json.dumps(body).encode()
            handler.headers = Message()
            for name, val in [('Host', '127.0.0.1:32119'), ('Content-Type', 'application/json'), ('Content-Length', str(len(raw)))]:
                handler.headers[name] = val
            handler.rfile, handler.wfile, handler.connection = io.BytesIO(raw), io.BytesIO(), Mock()
            handler.send_response, handler.send_header, handler.end_headers = Mock(), Mock(), Mock()
            handler.handle_api()
            handler.send_response.assert_called_once_with(401)
            agent.rotate.assert_not_called()
