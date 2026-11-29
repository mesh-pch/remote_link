"""Display names are non-secret, persisted locally, authenticated and cosmetic."""
import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from device_name import load_name, rename, valid_name
from wire import Denied


class DeviceNameTests(unittest.TestCase):
    def fixture(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        agent = SimpleNamespace(state=Path(directory.name), configuration={'name': 'Old PC'},
            account_lock=threading.RLock(), session_lock=threading.RLock(),
            local_account=Mock(), rpc=Mock(return_value={'ok': True}),
            identity='123456789', grants={'unchanged': object()}, p2p=Mock())
        return agent

    def test_name_persists_without_identity_grants_or_transport_changes(self):
        a = self.fixture()
        grants = a.grants.copy()
        rename(a, 'private-test-token', '办公室工作站')
        a.local_account.assert_called_once_with('private-test-token')
        a.rpc.assert_called_once_with('device-name', token='private-test-token', name='办公室工作站')
        self.assertEqual(load_name(a.state / 'device-name.json', 'Old PC'), '办公室工作站')
        self.assertEqual(a.configuration['name'], '办公室工作站')
        self.assertEqual(a.identity, '123456789')
        self.assertEqual(a.grants, grants)
        self.assertEqual(a.p2p.mock_calls, [])
        self.assertEqual((a.state / 'device-name.json').stat().st_mode & 0o777, 0o600)
        self.assertNotIn('token', (a.state / 'device-name.json').read_text())

    def test_invalid_name_unauthorized_or_failed_sync_never_saves_success(self):
        for name in ['', ' ', 'a' * 65, 'bad\nname', 'bad\u202ename', None, 3, ' leading']:
            with self.subTest(name=repr(name)), self.assertRaises(Denied):
                valid_name(name)
        for rejected in ['local_account', 'rpc']:
            a = self.fixture()
            getattr(a, rejected).side_effect = Denied(401, 'unit denied')
            with self.assertRaises(Denied):
                rename(a, 'unit-invalid', 'New PC')
            self.assertEqual(a.configuration['name'], 'Old PC')
            self.assertFalse(list(a.state.iterdir()))

    def test_unsafe_saved_name_is_rejected_without_following_symlinks(self):
        a = self.fixture()
        path = a.state / 'device-name.json'
        other = a.state / 'unrelated'
        other.write_text(json.dumps({'name': 'Do not change'}))
        path.symlink_to(other)
        with self.assertRaises(Denied):
            rename(a, 'unit', 'New PC')
        a.rpc.assert_not_called()
        self.assertEqual(json.loads(other.read_text())['name'], 'Do not change')

    def test_disk_failure_after_sync_rolls_back_advertised_name_and_reports_error(self):
        a = self.fixture()
        replace = Path.replace
        def fail_on_commit(path, target):
            if target.name == 'device-name.json':
                raise OSError('unit disk failure')
            return replace(path, target)
        with patch.object(Path, 'replace', fail_on_commit), self.assertRaises(OSError):
            rename(a, 'unit', 'New PC')
        self.assertEqual([call.kwargs['name'] for call in a.rpc.call_args_list], ['New PC', 'Old PC'])
        self.assertFalse(list(a.state.iterdir()))
        self.assertEqual(a.configuration['name'], 'Old PC')
