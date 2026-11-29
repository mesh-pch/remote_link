"""Synthetic child exits only; no services, listeners or real desktops."""
import unittest
from unittest.mock import Mock
from service_watch import CaptureWatch


class CaptureWatchTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.process = Mock()
        self.process.poll.return_value = None
        self.spawn, self.ready, self.failed = Mock(return_value=self.process), Mock(return_value=True), Mock()
        self.watch = CaptureWatch(self.spawn, self.ready, self.failed, lambda: self.now)

    def test_segfault_is_reported_once_and_recovery_is_bounded(self):
        self.watch.tick()
        self.watch.tick()
        self.assertTrue(self.watch.available())
        self.process.poll.return_value = -11
        self.watch.tick()
        self.assertFalse(self.watch.available())
        self.failed.assert_called_once_with(self.process, -11)
        for _ in range(20):
            self.watch.tick()
        self.assertEqual(self.spawn.call_count, 1)
        self.now += 1
        self.process.poll.return_value = None
        self.watch.tick()
        self.watch.tick()
        self.assertTrue(self.watch.available())
        self.assertEqual(self.watch.snapshot()['restarts'], 1)

    def test_repeated_start_failure_cannot_spin_or_expose_exception_contents(self):
        self.spawn.side_effect = OSError('synthetic-private-path-cookie')
        for delay in (1, 2, 4, 8, 16, 30, 30):
            self.watch.tick()
            self.assertEqual(self.watch.next_start, self.now + delay)
            self.now += delay
        self.assertNotIn('cookie', str(self.watch.snapshot()))

    def test_live_but_unready_capture_has_deadline_and_is_never_advertised_ready(self):
        self.ready.return_value = False
        self.watch.tick()
        self.now += 8
        self.watch.tick()
        self.process.terminate.assert_called_once()
        self.assertEqual(self.watch.last_exit, 'startup_timeout')
        self.assertFalse(self.watch.available())

    def test_stable_capture_resets_backoff_but_does_not_restart(self):
        self.watch.failures = 5
        self.watch.tick()
        self.now += 120
        self.watch.tick()
        self.assertEqual(self.watch.failures, 0)
        self.assertTrue(self.watch.available())
        self.spawn.assert_called_once()
