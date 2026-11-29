"""Installer compatibility without root, firewall changes or services."""
import subprocess
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from install_helper import (existing_unit_matches, firewall_capabilities, helper_state,
                            recover_existing, start_helper, validate_existing)


class FirewallCapabilitiesTests(unittest.TestCase):
    def test_nft_keeps_existing_minimal_capabilities(self):
        with patch('install_helper.subprocess.run', return_value=Mock(stdout='iptables v1.8.7 (nf_tables)\n')) as run:
            self.assertEqual(firewall_capabilities(), 'CAP_NET_ADMIN CAP_CHOWN')
        args, kwargs = run.call_args
        self.assertEqual(args, (['/usr/sbin/iptables', '--version'],))
        self.assertEqual(kwargs['env'], {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
        self.assertTrue(kwargs['check'])
        self.assertEqual(kwargs['timeout'], 3)
        self.assertNotIn('shell', kwargs)

    def test_legacy_only_adds_raw_socket_kernel_control_capability(self):
        for version in ('1.8.7', '1.8.10'):
            with self.subTest(version=version), patch('install_helper.subprocess.run',
                    return_value=Mock(stdout=f'iptables v{version} (legacy)\n')):
                self.assertEqual(firewall_capabilities(), 'CAP_NET_ADMIN CAP_CHOWN CAP_NET_RAW')

    def test_unknown_or_malformed_backend_fails_closed(self):
        for value in ('', 'iptables v1.8.7 (unknown)', 'iptables v1.8.7',
                      'iptables v1.8.7 (legacy) extra', 'warning\niptables v1.8.7 (legacy)',
                      'iptables v1.8.7 (nf_tables)\niptables v1.8.7 (legacy)'):
            with self.subTest(value=value), patch('install_helper.subprocess.run', return_value=Mock(stdout=value)):
                with self.assertRaises(ValueError):
                    firewall_capabilities()

    def test_command_failure_does_not_silently_add_capabilities(self):
        for error in (FileNotFoundError(), subprocess.TimeoutExpired('iptables', 3),
                      subprocess.CalledProcessError(1, 'iptables')):
            with self.subTest(error=type(error).__name__), patch('install_helper.subprocess.run', side_effect=error):
                with self.assertRaises(type(error)):
                    firewall_capabilities()


class ExistingHelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.tree = self.root / 'net-helper-1000'
        self.tree.mkdir(mode=0o755)
        self.binary = self.tree / 'remote-link-agent'
        self.binary.write_bytes(b'existing frozen helper')
        self.binary.chmod(0o755)
        self.library = self.tree / 'runtime.so'
        self.library.write_bytes(b'existing library')
        self.library.chmod(0o644)
        self.configuration = self.root / 'net-helper-1000.json'
        self.expected = {'uid': 1000, 'device_id': '123456789',
                         'device_key': 'a' * 64, 'authority': 'b' * 64}
        self.configuration.write_text(json.dumps(self.expected))
        self.configuration.chmod(0o600)
        self.unit = 'remote-link-test-net-1000'
        self.capabilities = 'CAP_NET_ADMIN CAP_CHOWN'
        # Ordinary-user tests simulate root ownership only. All file kinds,
        # permissions, content, symlinks and inode behavior remain real.
        original = Path.lstat
        def root_stat(path, *args, **kwargs):
            values = list(original(path, *args, **kwargs))
            values[4] = 0 if path.name != 'wrong-owner' else 1001
            return os.stat_result(values)
        self.addCleanup(patch.stopall)
        patch('install_helper.Path.lstat', root_stat).start()

    def state(self, active='active'):
        def command(operation):
            return ('{ path=' + str(self.binary) + ' ; argv[]=' + str(self.binary) + ' ' + operation +
                    ' ' + str(self.configuration) + ' ; ignore_errors=no ; start_time=[n/a] ; pid=0 ; status=0 }')
        return {'LoadState': 'loaded', 'ActiveState': active, 'Transient': 'yes', 'Type': 'exec',
                'User': '', 'NoNewPrivileges': 'yes',
                'FragmentPath': '/run/systemd/transient/' + self.unit + '.service',
                'ExecStart': command('--net-helper'), 'ExecStopPost': command('--net-helper-cleanup')}

    def recover(self):
        recover_existing(self.tree, self.configuration, self.expected, self.unit, self.capabilities)

    def test_missing_transient_unit_restores_old_runtime_without_copying_or_rewriting(self):
        paths = [self.tree, self.binary, self.library, self.configuration]
        before = [(p.stat().st_ino, p.stat().st_mtime_ns) for p in paths]
        with patch('install_helper.helper_state', return_value={'LoadState': 'not-found'}), \
                patch('install_helper.start_helper') as start, \
                patch('install_helper.shutil.copytree') as copy, \
                patch('install_helper.private_json') as write:
            self.recover()
        start.assert_called_once_with(self.unit, self.binary, self.configuration, self.capabilities)
        copy.assert_not_called()
        write.assert_not_called()
        self.assertEqual(before, [(p.stat().st_ino, p.stat().st_mtime_ns) for p in paths])

    def test_active_own_helper_is_idempotent_without_restart(self):
        with patch('install_helper.helper_state', return_value=self.state()), \
                patch('install_helper.subprocess.run') as run, patch('install_helper.start_helper') as start:
            self.recover()
        run.assert_not_called()
        start.assert_not_called()

    def test_inactive_own_helper_is_started_not_recreated_or_enabled(self):
        for state in ('inactive', 'failed'):
            with self.subTest(state=state), patch('install_helper.helper_state', return_value=self.state(state)), \
                    patch('install_helper.subprocess.run') as run, patch('install_helper.start_helper') as start:
                self.recover()
                self.assertEqual(run.call_args.args[0], ['systemctl', 'start', self.unit + '.service'])
                start.assert_not_called()

    def test_identity_scope_must_match_exactly(self):
        for field, value in (('uid', 1001), ('device_id', '987654321'), ('device_key', 'c' * 64),
                             ('authority', 'd' * 64), ('extra', True)):
            with self.subTest(field=field):
                self.configuration.write_text(json.dumps({**self.expected, field: value}))
                with patch('install_helper.helper_state') as service:
                    with self.assertRaises(ValueError):
                        self.recover()
                    service.assert_not_called()

    def test_rejects_missing_partial_or_nonprivate_configuration(self):
        self.configuration.chmod(0o644)
        with self.assertRaises(ValueError):
            self.recover()
        self.configuration.unlink()
        with self.assertRaises(FileNotFoundError):
            self.recover()

    def test_rejects_writable_files_and_directories_in_old_tree(self):
        directory = self.tree / 'internal'
        directory.mkdir(mode=0o755)
        for item in (self.tree, self.binary, self.library, directory):
            old = item.stat().st_mode & 0o777
            for bits in (0o020, 0o002):
                with self.subTest(path=item.name, bits=bits):
                    item.chmod(old | bits)
                    with self.assertRaises(ValueError):
                        self.recover()
                    item.chmod(old)

    def test_rejects_symlinks_even_to_another_file_inside_root_tree(self):
        link = self.tree / 'alias.so'
        for target in (self.library, self.root / 'missing'):
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                self.recover()
            link.unlink()
        real = self.configuration.rename(self.root / 'configuration-original')
        self.configuration.symlink_to(real)
        with self.assertRaises(ValueError):
            self.recover()

    def test_rejects_nonroot_owner_special_files_and_privileged_mode(self):
        bad = self.tree / 'wrong-owner'
        bad.write_text('untrusted')
        with self.assertRaises(ValueError):
            self.recover()
        bad.unlink()
        fifo = self.tree / 'pipe'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            self.recover()
        fifo.unlink()
        self.binary.chmod(0o4755)
        with self.assertRaises(ValueError):
            self.recover()

    def test_rejects_nonexecutable_and_oversize_configuration(self):
        self.binary.chmod(0o644)
        with self.assertRaises(ValueError):
            self.recover()
        self.binary.chmod(0o755)
        self.configuration.write_text(' ' * 8193)
        with self.assertRaises(ValueError):
            self.recover()

    def test_unknown_same_name_unit_is_never_started(self):
        mutations = {'Transient': 'no', 'User': 'nobody', 'NoNewPrivileges': 'no', 'Type': 'simple',
                     'ExecStart': '{ path=/usr/bin/false ; argv[]=/usr/bin/false ; ignore_errors=no ; pid=0 }',
                     'ExecStopPost': '', 'FragmentPath': '/etc/systemd/system/' + self.unit + '.service'}
        for key, value in mutations.items():
            with self.subTest(field=key), patch('install_helper.helper_state',
                    return_value={**self.state('inactive'), key: value}), \
                    patch('install_helper.subprocess.run') as run:
                with self.assertRaises(ValueError):
                    self.recover()
                run.assert_not_called()
        for suffix in (' ; extra-argument', self.state()['ExecStart']):
            values = self.state()
            values['ExecStart'] += suffix
            self.assertFalse(existing_unit_matches(values, self.unit, self.binary, self.configuration))

    def test_stopping_service_is_not_raced(self):
        with patch('install_helper.helper_state', return_value=self.state('deactivating')), \
                patch('install_helper.subprocess.run') as run:
            with self.assertRaises(ValueError):
                self.recover()
            run.assert_not_called()


class HelperServiceTests(unittest.TestCase):
    def test_systemctl_not_found_and_loaded_are_distinguished(self):
        for code in (0, 1):
            with patch('install_helper.subprocess.run', return_value=Mock(
                    stdout='LoadState=not-found\nActiveState=inactive\n', returncode=code)) as run:
                self.assertEqual(helper_state('remote-link-test-net-1000')['LoadState'], 'not-found')
                self.assertNotIn('shell', run.call_args.kwargs)
        with patch('install_helper.subprocess.run', return_value=Mock(
                stdout='LoadState=loaded\nActiveState=active\n', returncode=0)):
            self.assertEqual(helper_state('remote-link-test-net-1000')['LoadState'], 'loaded')

    def test_ambiguous_or_failed_service_query_fails_closed(self):
        for text, code in (('', 1), ('LoadState=not-found\n', 2), ('LoadState=error\n', 0),
                           ('LoadState=loaded\n', 1), ('LoadState=loaded\nLoadState=not-found\n', 0),
                           ('unexpected output\n', 0)):
            with self.subTest(text=text, code=code), patch('install_helper.subprocess.run',
                    return_value=Mock(stdout=text, returncode=code)):
                with self.assertRaises(ValueError):
                    helper_state('remote-link-test-net-1000')

    def test_restore_uses_same_hardened_transient_command_and_never_enable(self):
        binary = Path('/opt/remote-link-test/net-helper-1000/remote-link-agent')
        config = Path('/etc/remote-link-test/net-helper-1000.json')
        with patch('install_helper.subprocess.run') as run:
            start_helper('remote-link-test-net-1000', binary, config, 'CAP_NET_ADMIN CAP_CHOWN')
        args = run.call_args.args[0]
        self.assertEqual(args[0], 'systemd-run')
        self.assertIn('--property=NoNewPrivileges=yes', args)
        self.assertIn('--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN', args)
        self.assertEqual(args[-3:], [str(binary), '--net-helper', str(config)])
        self.assertNotIn('enable', args)
        self.assertNotIn('restart', args)
        self.assertTrue(run.call_args.kwargs['check'])


if __name__ == '__main__':
    unittest.main()
