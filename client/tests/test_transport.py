import unittest
from unittest.mock import Mock, patch

from transport import PhysicalTransport


class TransportTests(unittest.TestCase):
    def transport(self):
        # No socket/CA loading in unit tests.
        result = PhysicalTransport.__new__(PhysicalTransport)
        result.server_ip = '192.0.2.10'
        result.interface = {'name': 'wlan0', 'host': '192.168.1.20', 'simulated': False}
        result.context = Mock()
        return result

    def test_socket_uses_interface_and_source_before_connect(self):
        transport, stream = self.transport(), Mock()
        stream.getsockopt.return_value = b'wlan0\0'
        with patch('transport.socket.socket', return_value=stream) as create:
            self.assertIs(transport.socket('tcp', ('192.0.2.10', 32117)), stream)
            self.assertEqual(create.call_count, 1)
        calls = stream.method_calls
        self.assertLess(next(i for i, call in enumerate(calls) if call[0] == 'setsockopt'),
                        next(i for i, call in enumerate(calls) if call[0] == 'connect'))
        stream.bind.assert_called_once_with(('192.168.1.20', 0))

    def test_binding_failure_never_creates_a_second_socket(self):
        transport, stream = self.transport(), Mock()
        stream.setsockopt.side_effect = PermissionError('test')
        with patch('transport.socket.socket', return_value=stream) as create:
            with self.assertRaises(PermissionError):
                transport.socket('tcp', ('192.0.2.10', 32117))
            self.assertEqual(create.call_count, 1)
        stream.close.assert_called_once()
        stream.connect.assert_not_called()

    def test_wrong_bound_interface_and_invalid_port_fail_closed(self):
        transport, stream = self.transport(), Mock()
        stream.getsockopt.return_value = b'tun0\0'
        with patch('transport.socket.socket', return_value=stream):
            with self.assertRaises(OSError):
                transport.socket('udp')
        stream.close.assert_called_once()
        with self.assertRaises(ValueError):
            transport.secure(7000)

    def test_bad_certificate_closes_socket_without_reconnecting(self):
        transport, stream = self.transport(), Mock()
        transport.context.wrap_socket.side_effect = OSError('test certificate failure')
        transport.socket = Mock(return_value=stream)
        with self.assertRaises(OSError):
            transport.secure(32118)
        transport.socket.assert_called_once_with('tcp', ('192.0.2.10', 32118))
        stream.close.assert_called_once()
