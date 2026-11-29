"""Client work solver and self-proof tests; no network or real identities."""
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import device_bootstrap as bootstrap
from identity import Identity


class FirstDeviceTests(unittest.TestCase):
    def test_work_uses_all_challenge_binding_fields(self):
        import hashlib
        nonce, public, installation = 'a' * 64, 'b' * 64, 'c' * 32
        solution = bootstrap.solve(nonce, public, installation, 16, threading.Event())
        wire = bootstrap.POW_DOMAIN + ':'.join((nonce, public, installation, solution)).encode()
        self.assertEqual(int.from_bytes(hashlib.sha256(wire).digest(), 'big') >> 240, 0)

    def test_work_limit_and_cancellation_are_local_and_bounded(self):
        event = threading.Event()
        event.set()
        with self.assertRaises(TimeoutError):
            bootstrap.solve('a' * 64, 'b' * 64, 'c' * 32, 20, event)
        for bits in (0, 15, 21, True, '20'):
            with self.assertRaises(ValueError):
                bootstrap.solve('a' * 64, 'b' * 64, 'c' * 32, bits, threading.Event())
        with self.assertRaises(ValueError):
            bootstrap.solve('not-a-challenge', 'b' * 64, 'c' * 32, 20, threading.Event())

    def test_recovery_uses_fresh_private_key_proof_no_shared_secret(self):
        with tempfile.TemporaryDirectory() as directory:
            identity = Identity(Path(directory) / 'device.key')
            node = bootstrap.node_name(identity.public)
            requests = []
            def exchange(value):
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(identity.public)).verify(
                    bytes.fromhex(value['proof']), bootstrap.canonical(value))
                self.assertNotIn('agent_key', value)
                self.assertNotIn('token', value)
                requests.append(value)
                return {'ok': True, 'registered': True, 'node': node, 'device_id': '123456789'}
            agent = SimpleNamespace(
                configuration={'first_installation_id': 'b' * 32},
                interface={'name': 'eth0', 'host': '192.168.2.10', 'simulated': False},
                device=identity, node=node, exchange=exchange, stop_requested=threading.Event())
            bootstrap.ensure(agent)
            bootstrap.ensure(agent)
            self.assertNotEqual(requests[0]['proof_nonce'], requests[1]['proof_nonce'])
            agent.exchange = lambda _: {'ok': True, 'registered': True, 'node': 'some-other-device',
                                         'device_id': '123456789'}
            with self.assertRaises(ValueError):
                bootstrap.ensure(agent)


if __name__ == '__main__':
    unittest.main()
