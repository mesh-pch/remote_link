"""Fresh install/upgrade tests in private directories; never touch this desktop."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from bundle_update import digest, rollback
from first_install import create, prepare, quoted_desktop_path, x11_environment
from identity import Identity


class FirstInstallTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o077)
        self.addCleanup(os.umask, previous_umask)
        self.directory = tempfile.TemporaryDirectory(prefix='remote-link-install-unit-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / 'public-package'
        self.source.mkdir(mode=0o700)
        self.home = self.root / 'home'
        self.home.mkdir(mode=0o700)
        self.authority = self.home / '.Xauthority'
        self.authority.write_bytes(b'synthetic-x11-cookie')
        self.authority.chmod(0o600)
        self.environment = {'DISPLAY': ':99', 'XAUTHORITY': str(self.authority),
                            'XDG_SESSION_TYPE': 'x11'}
        self.files = {
            'bin/remote-link-desktop': b'synthetic-ui',
            'bin/remote-link-capture': b'synthetic-capture',
            'bin/remote-link-agent/remote-link-agent': b'synthetic-agent',
            'tools/usr/lib/x86_64-linux-gnu/library.so': b'synthetic-library',
            'assets/remote-link.svg': b'<svg/>', 'assets/server-ca.crt': b'public-fixture-ca',
            'licenses/NOTICE': b'fixture',
        }
        self.package()
        self.probe = Mock()
        self.idle = Mock()

    def package(self, version='0.1.0-test'):
        rows = {}
        for name, data in self.files.items():
            path = self.source / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o700 if name.startswith('bin/') else 0o600)
            rows[name] = {'sha256': digest(path), 'size': len(data),
                          'executable': name.startswith('bin/')}
        manifest = {'format': 1, 'kind': 'linux-client-release', 'version': version,
                    'platform': 'ubuntu-22.04-x86_64-x11', 'files': rows,
                    'new_computer_supported': True, 'contains_device_or_account_credentials': False}
        path = self.source / 'manifest.json'
        path.write_text(json.dumps(manifest))
        path.chmod(0o600)

    def install(self):
        return prepare(self.source, self.home, self.environment,
                       check_probe=self.probe, check_idle=self.idle)

    def test_clean_install_is_private_no_shared_key_and_public_source_unchanged(self):
        before = {p.relative_to(self.source): digest(p) for p in self.source.rglob('*') if p.is_file()}
        bundle = self.install()
        config = json.loads((bundle / 'client/config.json').read_text())
        self.assertRegex(config['node'], r'^dev_[a-f0-9]{28}$')
        self.assertRegex(config['first_installation_id'], r'^[a-f0-9]{32}$')
        self.assertEqual(config['server_ip'], '203.0.113.10')
        self.assertFalse((bundle / 'client/agent-key').exists())
        self.assertEqual(len((bundle / 'client/state/device.ed25519').read_bytes()), 32)
        self.assertFalse((bundle / 'client/state/remembered-login.json').exists())
        self.assertFalse(list((bundle / 'client/desktop').iterdir()))
        self.assertEqual(before, {p.relative_to(self.source): digest(p) for p in self.source.rglob('*') if p.is_file()})
        for path in (bundle, *bundle.rglob('*')):
            self.assertEqual(path.lstat().st_mode & 0o077, 0)
        self.probe.assert_called_once()
        self.idle.assert_not_called()

    def test_two_installations_generate_distinct_private_identities(self):
        one = self.install()
        other = self.root / 'second-home'
        other.mkdir(mode=0o700)
        two = prepare(self.source, other, self.environment, check_probe=Mock())
        self.assertNotEqual(Identity(one / 'client/state/device.ed25519').public,
                            Identity(two / 'client/state/device.ed25519').public)
        self.assertNotEqual(json.loads((one / 'client/config.json').read_text())['node'],
                            json.loads((two / 'client/config.json').read_text())['node'])

    def test_reopening_same_version_does_not_reinstall_or_touch_identity(self):
        bundle = self.install()
        before = digest(bundle / 'client/state/device.ed25519')
        self.assertEqual(self.install(), bundle)
        self.assertEqual(digest(bundle / 'client/state/device.ed25519'), before)
        self.assertEqual(self.probe.call_count, 1)
        self.idle.assert_not_called()

    def test_failed_clean_probe_never_publishes_a_partial_installation(self):
        self.probe.side_effect = RuntimeError('synthetic loader failure')
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertFalse((self.home / '.local/share/remote-link/installation').exists())
        self.assertEqual(len(list((self.home / '.local/share/remote-link').glob('.remote-link-install-*'))), 1)

    def test_tampered_file_is_rejected_without_generating_device_identity(self):
        (self.source / 'bin/remote-link-desktop').write_bytes(b'synthetic-bad')
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(list(self.home.rglob('device.ed25519')))

    def test_symlink_payload_and_symlink_install_directory_rejected(self):
        original = self.source / 'assets/server-ca.crt'
        original.unlink()
        original.symlink_to(self.authority)
        with self.assertRaises(ValueError):
            self.install()
        original.unlink()
        self.package()
        data = self.home / '.local/share/remote-link'
        data.mkdir(mode=0o700, parents=True, exist_ok=True)
        (data / 'installation').symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.install()

    def test_upgrade_and_rollback_preserve_keys_configuration_and_login(self):
        bundle = self.install()
        login = bundle / 'client/state/remembered-login.json'
        login.write_bytes(b'synthetic-non-bearer-reference')
        login.chmod(0o600)
        before = {p.relative_to(bundle / 'client'): digest(p)
                  for p in (bundle / 'client').rglob('*') if p.is_file()}
        self.files['bin/remote-link-desktop'] = b'upgraded-ui'
        self.package('0.1.0-test2')
        self.assertEqual(self.install(), bundle)
        self.assertEqual((bundle / 'bin/remote-link-desktop').read_bytes(), b'upgraded-ui')
        self.assertEqual(before, {p.relative_to(bundle / 'client'): digest(p)
                                 for p in (bundle / 'client').rglob('*') if p.is_file()})
        transaction = next((bundle / 'updates').glob('offline-update-*'))
        rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.assertEqual((bundle / 'bin/remote-link-desktop').read_bytes(), b'synthetic-ui')
        self.assertEqual(before, {p.relative_to(bundle / 'client'): digest(p)
                                 for p in (bundle / 'client').rglob('*') if p.is_file()})
        self.assertEqual(json.loads((bundle / 'release.json').read_text())['version'], '0.1.0-test')
        # Relaunch must not mistake the rolled-back binaries for the new
        # release. It goes through the updater again, with normal idle checks.
        self.assertEqual(self.install(), bundle)
        self.assertEqual((bundle / 'bin/remote-link-desktop').read_bytes(), b'upgraded-ui')

    def test_release_ca_and_marker_upgrade_and_rollback_are_one_transaction(self):
        bundle = self.install()
        key = digest(bundle / 'client/state/device.ed25519')
        old_marker = (bundle / 'release.json').read_bytes()
        self.files['assets/server-ca.crt'] = b'renewed-public-ca'
        self.package('0.1.0-renewed')
        self.install()
        self.assertEqual((bundle / 'client/ca.crt').read_bytes(), b'renewed-public-ca')
        transaction = next((bundle / 'updates').glob('offline-update-*'))
        rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.assertEqual((bundle / 'client/ca.crt').read_bytes(), b'public-fixture-ca')
        self.assertEqual((bundle / 'release.json').read_bytes(), old_marker)
        self.assertEqual(digest(bundle / 'client/state/device.ed25519'), key)

    def test_failed_upgrade_restores_previous_ca_and_release_marker(self):
        bundle = self.install()
        before = {name: (bundle / name).read_bytes()
                  for name in ('client/ca.crt', 'release.json', 'bin/remote-link-desktop')}
        self.files['assets/server-ca.crt'] = b'new-public-ca'
        self.package('0.1.0-bad')
        self.probe.side_effect = RuntimeError('synthetic failure')
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertEqual(before, {name: (bundle / name).read_bytes() for name in before})

    def test_failed_rollback_restores_new_ca_marker_and_binaries_for_retry(self):
        bundle = self.install()
        self.files['assets/server-ca.crt'] = b'new-public-ca'
        self.files['bin/remote-link-desktop'] = b'new-ui'
        self.package('0.1.0-new')
        self.install()
        transaction = next((bundle / 'updates').glob('offline-update-*'))
        before = {name: (bundle / name).read_bytes()
                  for name in ('client/ca.crt', 'release.json', 'bin/remote-link-desktop')}
        with self.assertRaises(RuntimeError):
            rollback(transaction, check_idle=Mock(), check_probe=Mock(side_effect=RuntimeError('probe')))
        self.assertEqual(before, {name: (bundle / name).read_bytes() for name in before})
        original_replace = os.replace
        def fail_marker_once(source, target):
            if Path(source) == transaction / 'previous/metadata/release.json':
                raise OSError('synthetic partial metadata rename')
            return original_replace(source, target)
        with patch('bundle_update.os.replace', side_effect=fail_marker_once), self.assertRaises(OSError):
            rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.assertEqual(before, {name: (bundle / name).read_bytes() for name in before})
        rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.assertEqual((bundle / 'client/ca.crt').read_bytes(), b'public-fixture-ca')
        self.assertEqual(json.loads((bundle / 'release.json').read_text())['version'], '0.1.0-test')

    def test_later_ca_change_is_not_silently_overwritten_by_rollback(self):
        bundle = self.install()
        self.package('0.1.0-new')
        self.install()
        transaction = next((bundle / 'updates').glob('offline-update-*'))
        (bundle / 'client/ca.crt').write_bytes(b'later-user-trust-config')
        with self.assertRaises(ValueError):
            rollback(transaction, check_idle=Mock(), check_probe=Mock())
        self.assertEqual((bundle / 'client/ca.crt').read_bytes(), b'later-user-trust-config')

    def test_legacy_menu_adopts_same_bundle_and_routes_future_launches_through_package(self):
        original = self.install()
        parent = self.home / 'projects'
        parent.mkdir(mode=0o700)
        legacy = parent / 'legacy-bundle'
        original.rename(legacy)
        data = self.home / '.local/share/remote-link'
        (data / 'installation.json').unlink()
        (legacy / 'release.json').unlink()
        menu = self.home / '.local/share/applications/remote-link.desktop'
        menu.parent.mkdir(mode=0o700)
        menu.write_text('[Desktop Entry]\nType=Application\nName=Remote Link\n'
                        f'Exec="{legacy}/bin/remote-link-desktop"\nIcon=remote-link\n')
        menu.chmod(0o644)
        key = digest(legacy / 'client/state/device.ed25519')
        parent.chmod(0o775)
        with patch('bundle_update.private_primary_group_parent', return_value=True):
            self.assertEqual(self.install(), legacy)
            self.assertIn('Exec=/usr/bin/remote-link\n', menu.read_text())
            self.assertTrue(list(data.glob('menu-before-package-*.desktop')))
            self.assertEqual(json.loads((data / 'installation.json').read_text())['bundle'], str(legacy))
            self.files['bin/remote-link-desktop'] = b'next-ui'
            self.package('0.1.0-next')
            self.assertEqual(self.install(), legacy)
            self.assertEqual((legacy / 'bin/remote-link-desktop').read_bytes(), b'next-ui')
        self.assertEqual(digest(legacy / 'client/state/device.ed25519'), key)
        self.assertFalse(original.exists())
        self.assertEqual(parent.stat().st_mode & 0o777, 0o775)

    def test_missing_registered_legacy_install_does_not_generate_new_identity(self):
        bundle = self.install()
        bundle.rename(bundle.with_name('retained-old-install'))
        with self.assertRaises(OSError):
            self.install()
        self.assertFalse(bundle.exists())

    def test_failed_upgrade_probe_restores_previous_binaries(self):
        bundle = self.install()
        private = digest(bundle / 'client/state/device.ed25519')
        self.files['bin/remote-link-desktop'] = b'bad-new-ui'
        self.package('0.1.0-test2')
        self.probe.side_effect = RuntimeError('synthetic incompatible binary')
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertEqual((bundle / 'bin/remote-link-desktop').read_bytes(), b'synthetic-ui')
        self.assertEqual(digest(bundle / 'client/state/device.ed25519'), private)

    def test_busy_upgrade_never_stops_or_modifies_running_install(self):
        bundle = self.install()
        self.files['bin/remote-link-desktop'] = b'new-ui'
        self.package('0.1.0-test2')
        self.idle.side_effect = RuntimeError('active remote session')
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertEqual((bundle / 'bin/remote-link-desktop').read_bytes(), b'synthetic-ui')
        self.assertFalse((bundle / 'updates').exists())

    def test_x11_requires_this_users_real_display_authority(self):
        for changes in ({'DISPLAY': ''}, {'DISPLAY': 'remote:0'}, {'XDG_SESSION_TYPE': 'wayland'},
                        {'XAUTHORITY': str(self.home / 'missing')}):
            with self.assertRaises((OSError, ValueError)):
                x11_environment({**self.environment, **changes})

    def autostart_fixture(self, bundle, *, enabled='true', hidden=None, config_root=None):
        installation = 'desktop-0123456789abcdef0123456789abcdef'
        preferences = bundle / 'client/desktop/desktop.json'
        preferences.write_text(json.dumps({'installation_id': installation, 'startup': enabled == 'true'}))
        preferences.chmod(0o600)
        directory = (config_root or self.home / '.config') / 'autostart'
        directory.mkdir(mode=0o700, parents=True)
        path = directory / ('remote-link-' + installation[8:] + '.desktop')
        old_exec = (f'Exec="{bundle}/bin/remote-link-desktop" '
                    f'--config-dir "{bundle}/client/desktop"\n')
        text = ('[Desktop Entry]\nType=Application\nName=Remote Link\n' + old_exec +
                'Terminal=false\nStartupWMClass=remote-link\n'
                'X-GNOME-Autostart-enabled=' + enabled + '\n'
                'X-Remote-Link-Installation=' + installation + '\n')
        if hidden is not None:
            text += 'Hidden=' + hidden + '\n'
        path.write_text(text)
        path.chmod(0o600)
        return path, preferences, text, old_exec

    def test_existing_owned_autostart_moves_to_package_without_changing_private_state(self):
        bundle = self.install()
        path, preferences, text, old_exec = self.autostart_fixture(bundle)
        before = {name: digest(bundle / name) for name in
                  ('client/desktop/desktop.json', 'client/config.json', 'client/state/device.ed25519')}
        self.assertEqual(self.install(), bundle)
        self.assertEqual(path.read_text(), text.replace(old_exec, 'Exec=/usr/bin/remote-link\n'))
        self.assertEqual(before, {name: digest(bundle / name) for name in before})
        backups = list((self.home / '.local/share/remote-link').glob('autostart-before-package-*.desktop'))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), text)
        modified = path.stat().st_mtime_ns
        self.install()
        self.assertEqual(path.stat().st_mtime_ns, modified)
        self.assertEqual(len(list(backups[0].parent.glob('autostart-before-package-*.desktop'))), 1)

    def test_autostart_preserves_disabled_and_hidden_flags(self):
        bundle = self.install()
        path, _, text, old_exec = self.autostart_fixture(bundle, enabled='false', hidden='true')
        self.install()
        self.assertEqual(path.read_text(), text.replace(old_exec, 'Exec=/usr/bin/remote-link\n'))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_first_launch_does_not_create_or_enable_autostart(self):
        bundle = self.install()
        self.assertFalse((self.home / '.config').exists())
        (bundle / 'client/desktop/desktop.json').write_text(json.dumps(
            {'installation_id': 'desktop-0123456789abcdef0123456789abcdef'}))
        self.install()
        self.assertFalse((self.home / '.config').exists())

    def test_autostart_respects_safe_xdg_config_home_only(self):
        bundle = self.install()
        custom = self.home / 'custom-config'
        path, _, text, old_exec = self.autostart_fixture(bundle, config_root=custom)
        self.environment['XDG_CONFIG_HOME'] = str(custom)
        self.install()
        self.assertEqual(path.read_text(), text.replace(old_exec, 'Exec=/usr/bin/remote-link\n'))
        self.assertFalse((self.home / '.config').exists())

    def test_autostart_skips_custom_extra_arguments_or_other_installations(self):
        bundle = self.install()
        path, _, text, old_exec = self.autostart_fixture(bundle)
        for changed in (text.replace(old_exec, old_exec.rstrip() + ' --custom\n'),
                        text.replace('/bin/remote-link-desktop', '/bin/other-program'),
                        text + 'X-Custom-Setting=true\n',
                        text.replace('X-Remote-Link-Installation=desktop-',
                                     'X-Remote-Link-Installation=foreign-')):
            path.write_text(changed)
            self.install()
            self.assertEqual(path.read_text(), changed)
        self.assertFalse(list((self.home / '.local/share/remote-link').glob('autostart-before-package-*')))

    def test_autostart_does_not_follow_xdg_directory_symlinks(self):
        bundle = self.install()
        custom = self.home / 'custom-config'
        path, _, text, _ = self.autostart_fixture(bundle, config_root=custom)
        link = self.home / 'linked-config'
        link.symlink_to(custom, target_is_directory=True)
        self.environment['XDG_CONFIG_HOME'] = str(link)
        self.install()
        self.assertEqual(path.read_text(), text)
        self.assertFalse(list((self.home / '.local/share/remote-link').glob('autostart-before-package-*')))

    def test_autostart_skips_symlink_or_writable_entry_and_relative_config_home(self):
        bundle = self.install()
        path, _, text, _ = self.autostart_fixture(bundle)
        path.chmod(0o666)
        self.install()
        self.assertEqual(path.read_text(), text)
        path.chmod(0o600)
        actual = path.with_suffix('.original')
        path.rename(actual)
        path.symlink_to(actual)
        self.install()
        self.assertEqual(actual.read_text(), text)
        path.unlink()
        actual.rename(path)
        self.environment['XDG_CONFIG_HOME'] = 'relative-config'
        self.install()
        self.assertEqual(path.read_text(), text)

    def test_autostart_escaping_matches_native_desktop_entry(self):
        self.assertEqual(quoted_desktop_path(Path('/private/a $`%"/app')),
                         r'"/private/a \\$\\`%%\\"/app"')
        with self.assertRaises(ValueError):
            quoted_desktop_path(Path('/private/new\nline'))


if __name__ == '__main__':
    unittest.main()
