import threading
import unittest
from unittest.mock import Mock
from desktop_flow import DesktopFlow
from wire import Denied


class FakeAgent:
    def __init__(self):
        self.desktop_generation = 1
        self.desktop_clients = Mock()
        self.close_handle = Mock()
        self.cancel_desktop_preparation = Mock()
        self.open_prepared_desktop = Mock(return_value={'ok': True, 'message': 'opened'})
        self.entered, self.proceed, self.finished = threading.Event(), threading.Event(), threading.Event()
        self.calls = 0

    def local_account(self, token):
        if token not in ('owner-a', 'owner-b'):
            raise Denied(401, '请先认证本机窗口')

    def establish(self, token, device_id, code, mode, phase_callback=None,
                  lease_callback=None, cancelled=None):
        self.calls += 1
        self.cancellation = cancelled
        lease_callback('a' * 64)
        phase_callback('secure')
        self.entered.set()
        self.proceed.wait(2)
        return 'private-handle', {'lease': 'a' * 64, 'mode': mode}


class DesktopFlowTests(unittest.TestCase):
    def setUp(self):
        self.agent = FakeAgent()
        self.now = 100.0
        self.flow = DesktopFlow(self.agent, clock=lambda: self.now)
        # An explicit worker completion barrier, not a timing-dependent sleep.
        original = self.flow._prepare
        def prepare(*args):
            try:
                original(*args)
            finally:
                self.agent.finished.set()
        self.flow._prepare = prepare
        self.id, self.client = '1' * 32, '2' * 32

    def tearDown(self):
        self.agent.proceed.set()
        self.agent.finished.wait(3) if self.agent.calls else None

    def begin(self, mode='desktop'):
        value = self.flow.begin('owner-a', self.id, '123456789', '123456', mode, self.client)
        self.assertEqual(value, {'ok': True, 'attempt_id': self.id})
        self.assertTrue(self.agent.entered.wait(2))

    def ready(self, mode='desktop'):
        self.begin(mode)
        self.agent.proceed.set()
        self.assertTrue(self.agent.finished.wait(2))

    def test_progress_is_real_bounded_and_never_contains_secrets_or_a_grant(self):
        self.begin()
        value = self.flow.status('owner-a')
        self.assertEqual(value['phase'], 'secure')
        self.assertEqual(set(value), {'attempt_id', 'device_id', 'mode', 'phase', 'expires_in', 'error'})
        self.assertNotIn('owner-a', str(value))
        self.assertNotIn('123456', [str(item) for item in value.values()])
        self.agent.proceed.set()
        self.assertTrue(self.agent.finished.wait(2))
        self.assertEqual(self.flow.status('owner-a')['phase'], 'ready')
        self.agent.open_prepared_desktop.assert_not_called()

    def test_start_reuses_verified_lease_only_after_parameters_and_preserves_view_mode(self):
        self.ready('desktop-view')
        self.assertEqual(self.flow.status('owner-a')['mode'], 'desktop-view')
        self.assertEqual(self.flow.open('owner-a', self.id, 4, False, False)['message'], 'opened')
        self.assertEqual(self.agent.calls, 1)
        self.agent.open_prepared_desktop.assert_called_once_with('private-handle', 4, control=False, clipboard=False,
                                                               ui_owner=self.flow.owner('owner-a'))
        self.assertIsNone(self.flow.status('owner-a'))

    def test_other_account_cannot_observe_open_or_cancel_held_authorization(self):
        self.ready()
        self.assertIsNone(self.flow.status('owner-b'))
        for action in [lambda: self.flow.cancel('owner-b', self.id),
                       lambda: self.flow.open('owner-b', self.id, 7)]:
            with self.assertRaises(Denied) as error:
                action()
            self.assertEqual(error.exception.status, 403)
        self.agent.open_prepared_desktop.assert_not_called()
        self.agent.close_handle.assert_not_called()

    def test_cancelling_a_live_prepare_cannot_open_a_late_ready_result(self):
        self.begin()
        self.flow.cancel('owner-a', self.id)
        self.assertTrue(self.agent.cancellation.is_set())
        self.agent.cancel_desktop_preparation.assert_called_once_with('a' * 64)
        self.agent.proceed.set()
        self.assertTrue(self.agent.finished.wait(2))
        self.assertIsNone(self.flow.status('owner-a'))
        self.agent.close_handle.assert_called_once_with('private-handle')
        with self.assertRaises(Denied):
            self.flow.open('owner-a', self.id, 7)
        self.agent.open_prepared_desktop.assert_not_called()

    def test_expiry_while_ice_is_pending_reclaims_only_its_lease_immediately(self):
        self.begin()
        self.now += 120
        self.assertIsNone(self.flow.status('owner-a'))
        self.assertTrue(self.agent.cancellation.is_set())
        self.agent.cancel_desktop_preparation.assert_called_once_with('a' * 64)
        self.agent.close_handle.assert_not_called()
        self.agent.proceed.set()
        self.assertTrue(self.agent.finished.wait(2))
        self.agent.close_handle.assert_called_once_with('private-handle')

    def test_a_different_owner_cannot_see_the_wizard_but_expired_work_cannot_block_them(self):
        self.begin()
        self.assertIsNone(self.flow.status('owner-b'))
        self.agent.cancel_desktop_preparation.assert_not_called()
        self.now += 120
        self.assertIsNone(self.flow.status('owner-b'))
        self.agent.cancel_desktop_preparation.assert_called_once_with('a' * 64)
        self.assertIsNone(self.flow.current)

    def test_account_reset_cancels_its_pending_wizard_without_leaving_an_old_owner_lock(self):
        self.begin()
        self.flow.reset()
        self.flow.reset()
        self.agent.cancel_desktop_preparation.assert_called_once_with('a' * 64)
        self.assertTrue(self.agent.cancellation.is_set())
        self.assertIsNone(self.flow.current)

    def test_cancel_overtaking_begin_leaves_a_bounded_tombstone_not_a_revived_session(self):
        self.flow.cancel('owner-a', self.id)
        with self.assertRaises(Denied):
            self.flow.begin('owner-a', self.id, '123456789', '', 'desktop', self.client)
        self.assertEqual(self.agent.calls, 0)
        for number in range(100):
            self.flow.cancel('owner-a', f'{number:032x}')
        self.assertLessEqual(len(self.flow.cancelled), 32)

    def test_expiry_and_generation_cancel_without_touching_other_modes(self):
        for changed in ('time', 'generation'):
            with self.subTest(changed=changed):
                self.setUp()
                self.ready()
                if changed == 'time':
                    self.now += 120
                else:
                    self.agent.desktop_generation += 1
                self.assertIsNone(self.flow.status('owner-a'))
                self.agent.close_handle.assert_called_once_with('private-handle')
                self.assertIsNone(self.flow.status('owner-a'))
                self.agent.open_prepared_desktop.assert_not_called()

    def test_double_start_bad_quality_and_mode_never_create_extra_streams(self):
        self.ready()
        for quality in (True, 0, 5, '7'):
            with self.assertRaises(Denied):
                self.flow.open('owner-a', self.id, quality)
        self.agent.open_prepared_desktop.assert_not_called()
        with self.assertRaises(Denied):
            self.flow.open('owner-a', self.id, 7, False, True)
        self.flow.open('owner-a', self.id, 9)
        with self.assertRaises(Denied):
            self.flow.open('owner-a', self.id, 9)
        self.agent.open_prepared_desktop.assert_called_once()
        for mode in ('lan', 'chat', 'relay'):
            with self.assertRaises(Denied):
                self.flow.begin('owner-a', '3' * 32, '123456789', '', mode, self.client)

    def test_failure_displays_safe_error_and_does_not_invent_verified_steps(self):
        def fail(*_args, **_kwargs):
            raise Denied(403, '验证码无效')
        self.agent.establish = fail
        self.flow.begin('owner-a', self.id, '123456789', '000000', 'desktop', self.client)
        self.assertTrue(self.agent.finished.wait(2))
        value = self.flow.status('owner-a')
        self.assertEqual((value['phase'], value['error']), ('error', '验证码无效'))
        self.agent.open_prepared_desktop.assert_not_called()


if __name__ == '__main__':
    unittest.main()
