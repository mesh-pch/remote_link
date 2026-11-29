import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('native_menu', Path(__file__).resolve().parent.parent / 'scripts/install-native-menu.py')
menu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(menu)


class NativeMenuTests(unittest.TestCase):
    @staticmethod
    def bundle(root):
        (root / 'bin').mkdir(parents=True)
        binary = root / 'bin/remote-link-desktop'
        binary.write_bytes(b'unit-executable-not-run')
        binary.chmod(0o700)
        (root / 'assets').mkdir()
        (root / 'assets/remote-link.svg').write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>')
        (root / 'assets/remote-link.svg').chmod(0o600)
        return binary

    def test_entry_launches_executable_without_shell_or_secret_arguments(self):
        text = menu.entry(Path('/owned/Remote Link'))
        self.assertIn('Exec="/owned/Remote Link/bin/remote-link-desktop"', text)
        self.assertNotIn('start.sh', text)
        self.assertNotIn('/bin/sh', text)
        self.assertNotIn('--config-dir', text)
        self.assertNotIn('token', text)
        self.assertIn('Icon=/owned/Remote Link/assets/remote-link.svg', text)

    def test_special_exec_characters_are_escaped(self):
        text = menu.entry(Path('/owned/space $x `x` "x" %'))
        self.assertIn('%%', text)
        self.assertIn('\\\\$', text)
        self.assertIn('\\\\`', text)
        with self.assertRaises(ValueError):
            menu.entry(Path('/owned/new\nline'))

    def test_old_menu_is_backed_up_and_state_is_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, prefix = Path(tmp) / 'bundle', Path(tmp) / 'prefix'
            binary = self.bundle(root)
            (root / 'client').mkdir()
            state = root / 'client/identity'
            state.write_bytes(b'unit-state')
            applications = prefix / 'share/applications'
            applications.mkdir(parents=True)
            prefix.chmod(0o700)
            applications.chmod(0o700)
            old = applications / 'remote-link.desktop'
            old.write_text('old unit entry')
            with patch.object(menu.shutil, 'which', return_value=None):
                menu.install(root, prefix)
            self.assertEqual(state.read_bytes(), b'unit-state')
            self.assertIn(str(binary), old.read_text())
            backups = list((root / 'updates/native-entry-v1').glob('*/remote-link.desktop.previous'))
            self.assertEqual(backups[0].read_text(), 'old unit entry')
            icon = Path(next(line[5:] for line in old.read_text().splitlines() if line.startswith('Icon=')))
            self.assertTrue(icon.is_absolute())
            self.assertEqual(icon.read_bytes(), (root / 'assets/remote-link.svg').read_bytes())
            self.assertEqual((prefix / 'share/icons/hicolor/scalable/apps/remote-link.svg').read_bytes(),
                             icon.read_bytes())

    def test_changed_icon_changes_entry_path_and_backs_up_old_theme_icon(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, prefix = Path(tmp) / 'bundle', Path(tmp) / 'prefix'
            self.bundle(root)
            with patch.object(menu.shutil, 'which', return_value=None):
                menu.install(root, prefix)
                before = (prefix / 'share/applications/remote-link.desktop').read_text()
                previous = (root / 'assets/remote-link.svg').read_text()
                (root / 'assets/remote-link.svg').write_text('<svg xmlns="http://www.w3.org/2000/svg"><path/></svg>')
                menu.install(root, prefix)
            after = (prefix / 'share/applications/remote-link.desktop').read_text()
            self.assertNotEqual(before, after)
            backups = list((root / 'updates/native-entry-v1').glob('*/remote-link.svg.previous'))
            self.assertEqual(backups[0].read_text(), previous)

    def test_missing_or_symlink_icon_does_not_replace_menu(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, prefix = Path(tmp) / 'bundle', Path(tmp) / 'prefix'
            self.bundle(root)
            with patch.object(menu.shutil, 'which', return_value=None):
                menu.install(root, prefix)
                old = (prefix / 'share/applications/remote-link.desktop').read_text()
                (root / 'assets/remote-link.svg').unlink()
                with self.assertRaises(ValueError):
                    menu.install(root, prefix)
                (root / 'assets/remote-link.svg').symlink_to(Path(tmp) / 'unowned-icon')
                with self.assertRaises(ValueError):
                    menu.install(root, prefix)
            self.assertEqual((prefix / 'share/applications/remote-link.desktop').read_text(), old)

    def test_symlink_menu_refused_instead_of_overwriting_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            target = directory / 'target'
            target.write_text('do not modify')
            link = directory / 'entry'
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                menu.write_entry(link, 'new', directory)
            self.assertEqual(target.read_text(), 'do not modify')


if __name__ == '__main__':
    unittest.main()
