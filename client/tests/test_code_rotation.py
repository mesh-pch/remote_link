"""Code publication is separate from live P2P/session state; no sockets opened."""
import hashlib
import threading
import unittest
from unittest.mock import Mock, patch

from remote import Agent, CODE_SECONDS, Denied, new_temporary_password, CODE_ALPHABET, temporary_password_digest


class CodeRotationTests(unittest.TestCase):
    def agent(self):
        agent = Agent.__new__(Agent)
        agent.lock = threading.RLock()
        agent.code, agent.code_until = 'ABCD2345', 150
        agent.rpc = Mock(return_value={'ok': True})
        agent.p2p = Mock()
        agent.grants = {'existing-session': object()}
        return agent

    def test_manual_refresh_publishes_without_revoking_existing_sessions(self):
        agent = self.agent()
        grants = agent.grants.copy()
        with patch('remote.new_temporary_password', return_value='WXYZ6789'), \
                patch('remote.secrets.token_hex', return_value='e' * 32), \
                patch('remote.time.monotonic', return_value=100):
            agent.rotate()
        agent.rpc.assert_called_once_with('code', salt='e' * 32,
            digest=temporary_password_digest('WXYZ6789', 'e' * 32), invalidate=False)
        self.assertEqual(agent.code, 'WXYZ6789')
        self.assertEqual(agent.code_until, 100 + CODE_SECONDS)
        self.assertEqual(agent.grants, grants)
        self.assertEqual(agent.p2p.mock_calls, [])

    def test_password_is_uniform_random_mixed_and_unambiguous(self):
        values = {new_temporary_password() for _ in range(1000)}
        self.assertEqual(len(values), 1000)
        for value in values:
            self.assertEqual(len(value), 8)
            self.assertTrue(set(value).issubset(CODE_ALPHABET))
            self.assertTrue(any(c.isdigit() for c in value))
            self.assertTrue(any(c.isalpha() for c in value))
        # Reject single-class samples instead of fixing predictable positions.
        with patch('remote.secrets.choice', side_effect=list('ABCDEFGH23456789ABCD2345')):
            self.assertEqual(new_temporary_password(), 'ABCD2345')

    def test_failed_publication_keeps_visible_password_and_live_sessions(self):
        for error in (Denied(503, 'unavailable'), OSError('offline')):
            with self.subTest(error=type(error).__name__):
                agent = self.agent()
                grants = agent.grants.copy()
                agent.rpc.side_effect = error
                with self.assertRaises(type(error)):
                    agent.rotate()
                self.assertEqual((agent.code, agent.code_until), ('ABCD2345', 150))
                self.assertEqual(agent.grants, grants)
                self.assertEqual(agent.p2p.mock_calls, [])


if __name__ == '__main__':
    unittest.main()
