"""Offline updater transactions with synthetic bytes, never real installs."""
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from bundle_update import (ROOTS, apply, digest, installed, owned,
                           private_primary_group_parent, rollback, safe_path, unpack)


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.bundle = self.root / 'installed'
        self.bundle.mkdir(mode=0o700)
        for root in ROOTS:
            (self.bundle / root).mkdir(mode=0o700)
        self.files = {
            'bin/remote-link-desktop': b'new-ui',
            'bin/remote-link-capture': b'new-capture',
            'bin/remote-link-agent/remote-link-agent': b'new-agent',
            'assets/remote-link.svg': b'<svg/>',
            'tools/usr/lib/x86_64-linux-gnu/synthetic.so': b'new-library',
            'licenses/NOTICE': b'synthetic-license',
        }
        for name in self.files:
            path = self.bundle / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(b'previous-' + self.files[name])
            path.chmod(0o600)
        private = self.bundle / 'client'
        private.mkdir(mode=0o700)
        (private / 'state').mkdir(mode=0o700)
        for name in ('config.json', 'agent-key', 'state/remembered-login.json', 'state/device.ed25519'):
            (private / name).write_bytes(b'synthetic-private-state')
            (private / name).chmod(0o600)
        self.private_before = {str(p.relative_to(private)): digest(p)
                               for p in private.rglob('*') if p.is_file()}
        self.payload = self.root / 'payload.tar.gz'

    def package(self, *, extra=None, tamper=None):
        rows = {name: {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data),
                       'executable': name.startswith('bin/')} for name, data in self.files.items()}
        info = {'format': 1, 'kind': 'existing-installation-update', 'version': '0.1.0-test',
                'platform': 'ubuntu-22.04-x86_64-x11', 'files': rows}
        with tarfile.open(self.payload, 'w:gz') as archive:
            def add(name, data):
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            add('manifest.json', json.dumps(info).encode())
            for name, data in self.files.items():
                add(name, tamper if name == 'bin/remote-link-desktop' and tamper else data)
            if extra is not None:
                archive.addfile(extra, io.BytesIO(b''))
        return self.payload

    def unchanged_private(self):
        private = self.bundle / 'client'
        self.assertEqual(self.private_before, {str(p.relative_to(private)): digest(p)
                         for p in private.rglob('*') if p.is_file()})

    def test_update_and_rollback_preserve_all_private_state_and_old_binaries(self):
        transaction = apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
        for name, data in self.files.items():
            self.assertEqual((self.bundle / name).read_bytes(), data)
        self.unchanged_private()
        self.assertFalse((transaction / 'previous/client').exists())
        rollback(transaction, check_idle=Mock(), check_probe=Mock())
        for name, data in self.files.items():
            self.assertEqual((self.bundle / name).read_bytes(), b'previous-' + data)
        self.unchanged_private()
        with self.assertRaises(ValueError):
            rollback(transaction, check_idle=Mock(), check_probe=Mock())

    def test_failed_binary_probe_restores_old_install_and_preserves_evidence(self):
        with self.assertRaises(RuntimeError):
            apply(self.package(), self.bundle, check_idle=Mock(),
                  check_probe=Mock(side_effect=RuntimeError('synthetic ABI mismatch')))
        self.unchanged_private()
        for name, data in self.files.items():
            self.assertEqual((self.bundle / name).read_bytes(), b'previous-' + data)
        transaction = next((self.bundle / 'updates').glob('offline-update-*'))
        self.assertTrue(json.loads((transaction / 'failed.json').read_text())['restored'])

    def test_running_product_refuses_update_before_staging(self):
        with self.assertRaises(RuntimeError):
            apply(self.package(), self.bundle, check_idle=Mock(side_effect=RuntimeError('busy')))
        self.assertFalse((self.bundle / 'updates').exists())
        self.unchanged_private()

    def test_tampered_payload_and_unknown_paths_never_replace_programs(self):
        for extra in (tarfile.TarInfo('client/agent-key'), tarfile.TarInfo('../../outside')):
            with self.assertRaises(ValueError):
                apply(self.package(extra=extra), self.bundle, check_idle=Mock(), check_probe=Mock())
            self.assertEqual((self.bundle / 'bin/remote-link-desktop').read_bytes(), b'previous-new-ui')
        with self.assertRaises(ValueError):
            apply(self.package(tamper=b'bad-ui'), self.bundle, check_idle=Mock(), check_probe=Mock())
        self.unchanged_private()

    def test_symlink_archive_member_and_symlink_installation_are_rejected(self):
        extra = tarfile.TarInfo('bin/outside')
        extra.type, extra.linkname = tarfile.SYMTYPE, '/etc/passwd'
        with self.assertRaises(ValueError):
            apply(self.package(extra=extra), self.bundle, check_idle=Mock(), check_probe=Mock())
        link = self.root / 'alias'
        link.symlink_to(self.bundle, target_is_directory=True)
        with self.assertRaises(ValueError):
            installed(link)
        for name in ('/etc/passwd', 'client/config.json', 'bin/../client/agent-key', 'bin//file'):
            with self.assertRaises(ValueError):
                safe_path(name)

    def test_no_fresh_install_with_copied_or_embedded_identity(self):
        empty = self.root / 'new-computer'
        empty.mkdir(mode=0o700)
        with self.assertRaises((OSError, ValueError)):
            apply(self.package(), empty, check_idle=Mock(), check_probe=Mock())
        self.assertEqual(list(empty.iterdir()), [])

    def test_rollback_cannot_silently_overwrite_a_subsequent_program_change(self):
        transaction = apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
        (self.bundle / 'bin/remote-link-desktop').write_bytes(b'later-user-version')
        with self.assertRaises(ValueError):
            rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.assertEqual((self.bundle / 'bin/remote-link-desktop').read_bytes(), b'later-user-version')
        self.unchanged_private()

    def test_unpack_requires_all_files_and_keeps_private_modes(self):
        stage = self.root / 'stage'
        stage.mkdir(mode=0o700)
        info = unpack(self.package(), stage)
        self.assertEqual(len(info['files']), len(self.files))
        for name in self.files:
            self.assertEqual((stage / name).stat().st_mode & 0o077, 0)
        for path in stage.rglob('*'):
            if path.is_dir():
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_failed_rollback_probe_keeps_working_updated_version(self):
        transaction = apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
        with self.assertRaises(RuntimeError):
            rollback(transaction, check_idle=Mock(),
                     check_probe=Mock(side_effect=RuntimeError('synthetic rollback failure')))
        for name, data in self.files.items():
            self.assertEqual((self.bundle / name).read_bytes(), data)
        self.assertFalse((transaction / 'rollback.json').exists())
        self.unchanged_private()
        # A failed rollback can be retried; evidence is retained.
        rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.unchanged_private()

    def test_failed_rollback_move_restores_the_updated_version(self):
        transaction = apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
        original = os.replace
        def fail_once(source, target):
            if Path(source) == transaction / 'previous' / 'tools':
                raise OSError('synthetic rename failure')
            return original(source, target)
        with patch('bundle_update.os.replace', side_effect=fail_once), self.assertRaises(OSError):
            rollback(transaction, check_idle=Mock(), check_probe=Mock())
        for name, data in self.files.items():
            self.assertEqual((self.bundle / name).read_bytes(), data)
        self.unchanged_private()

    def test_concurrent_update_is_rejected(self):
        from bundle_update import update_lock
        updates = self.bundle / 'updates'
        updates.mkdir(mode=0o700)
        with update_lock(updates), self.assertRaises(RuntimeError):
            apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
        self.unchanged_private()

    def test_private_group_exception_only_applies_to_ancestors_not_bundle(self):
        parent = self.root / 'private-group-parent'
        parent.mkdir(mode=0o775)
        parent.chmod(0o775)
        target = parent / 'owned'
        target.mkdir(mode=0o700)
        with patch('bundle_update.private_primary_group_parent', return_value=True):
            self.assertEqual(owned(target, private=True), target)
            with self.assertRaises(ValueError):
                owned(parent)
        with patch('bundle_update.private_primary_group_parent', return_value=False):
            with self.assertRaises(ValueError):
                owned(target)
        self.assertEqual(parent.stat().st_mode & 0o777, 0o775)

    def test_legacy_public_assets_may_use_verified_private_group_not_private_state(self):
        (self.bundle / 'assets').chmod(0o775)
        with patch('bundle_update.private_primary_group_parent', return_value=True):
            self.assertEqual(installed(self.bundle), self.bundle)
            transaction = apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
            rollback(transaction, check_idle=Mock(), check_probe=Mock())
            self.assertEqual((self.bundle / 'assets').stat().st_mode & 0o777, 0o775)
            (self.bundle / 'client').chmod(0o770)
            with self.assertRaises(ValueError):
                installed(self.bundle)
        (self.bundle / 'client').chmod(0o700)
        with patch('bundle_update.private_primary_group_parent', return_value=False):
            with self.assertRaises(ValueError):
                installed(self.bundle)

    def test_legacy_public_updates_uses_private_child_and_preserves_old_mode(self):
        updates = self.bundle / 'updates'
        updates.mkdir(mode=0o775)
        updates.chmod(0o775)
        with patch('bundle_update.private_primary_group_parent', return_value=True):
            transaction = apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
            self.assertEqual(transaction.parent, updates / 'package-updates')
            self.assertEqual(transaction.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(updates.stat().st_mode & 0o777, 0o775)
            rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.unchanged_private()

    def test_private_child_never_bypasses_unfinished_legacy_update(self):
        updates = self.bundle / 'updates'
        updates.mkdir(mode=0o775)
        updates.chmod(0o775)
        interrupted = updates / 'offline-update-interrupted'
        interrupted.mkdir(mode=0o700)
        (interrupted / 'plan.json').write_text('{}')
        with patch('bundle_update.private_primary_group_parent', return_value=True):
            with self.assertRaisesRegex(RuntimeError, '未完成'):
                apply(self.package(), self.bundle, check_idle=Mock(), check_probe=Mock())
        self.assertEqual((self.bundle / 'bin/remote-link-desktop').read_bytes(), b'previous-new-ui')


class PrivatePrimaryGroupTests(unittest.TestCase):
    def setUp(self):
        self.uid = 1000
        self.info = SimpleNamespace(st_uid=1000, st_gid=1000, st_mode=0o40775)
        self.user = SimpleNamespace(pw_name='owner', pw_uid=1000, pw_gid=1000)
        self.group = SimpleNamespace(gr_name='owner', gr_gid=1000, gr_mem=[])
        self.all_groups = [self.group]
        self.sources = 'passwd: files systemd\ngroup: files systemd\n'
        self.local_users = 'owner:x:1000:1000:Owner:/home/owner:/bin/bash\n'
        self.local_groups = 'owner:x:1000:\n'
        self.members = [self.user]
        self.acls = []
        patches = [
            patch('bundle_update.os.getuid', return_value=1000),
            patch('bundle_update.os.listxattr', side_effect=lambda *a, **k: self.acls),
            patch('bundle_update.pwd.getpwuid', return_value=self.user),
            patch('bundle_update.grp.getgrgid', return_value=self.group),
            patch('bundle_update.grp.getgrall', side_effect=lambda: self.all_groups),
            patch('bundle_update.pwd.getpwall', side_effect=lambda: self.members),
            patch('bundle_update.pwd.getpwnam', side_effect=lambda name: next(
                user for user in self.members if user.pw_name == name)),
            patch('bundle_update.Path.read_text', autospec=True, side_effect=lambda path: {
                '/etc/nsswitch.conf': self.sources, '/etc/passwd': self.local_users,
                '/etc/group': self.local_groups}[str(path)]),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def allowed(self):
        return private_primary_group_parent(Path('/home/owner/projects'), self.info)

    def test_local_private_primary_group_is_allowed(self):
        self.assertTrue(self.allowed())

    def test_other_primary_or_supplementary_member_is_rejected(self):
        other = SimpleNamespace(pw_name='other', pw_uid=1001, pw_gid=1000)
        self.members.append(other)
        self.assertFalse(self.allowed())
        other.pw_gid = 1001
        self.group.gr_mem = ['other']
        self.assertFalse(self.allowed())

    def test_acl_world_write_nonprimary_group_and_other_owner_are_rejected(self):
        for acl in ('system.posix_acl_access', 'system.posix_acl_default'):
            self.acls = [acl]
            self.assertFalse(self.allowed())
        self.acls = []
        for field, value in (('st_mode', 0o40777), ('st_gid', 1234), ('st_uid', 1001)):
            previous = getattr(self.info, field)
            setattr(self.info, field, value)
            self.assertFalse(self.allowed())
            setattr(self.info, field, previous)

    def test_alias_group_with_same_gid_is_not_mistaken_for_private(self):
        self.members.append(SimpleNamespace(pw_name='other', pw_uid=1001, pw_gid=1001))
        self.all_groups.append(SimpleNamespace(gr_name='shared-alias', gr_gid=1000, gr_mem=['other']))
        self.assertFalse(self.allowed())
        self.all_groups = [self.group]
        self.local_groups += 'other-alias:x:1000:other\n'
        self.assertFalse(self.allowed())

    def test_remote_nss_or_missing_local_identity_fails_closed(self):
        self.sources = 'passwd: files sss\ngroup: files sss\n'
        self.assertFalse(self.allowed())
        self.sources = 'passwd: files\ngroup: files\n'
        self.local_users = ''
        self.assertFalse(self.allowed())


if __name__ == '__main__':
    unittest.main()
