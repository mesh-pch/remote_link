import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock


spec = importlib.util.spec_from_file_location(
    'release_runtime', Path(__file__).resolve().parents[1] / 'scripts/check-release-runtime.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class FrozenReleaseRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='remote-link-release-check-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.executable = self.root / 'remote-link-agent'
        self.executable.write_bytes(b'synthetic-frozen-agent')
        self.reader = Mock()
        self.archive = self.reader.return_value
        self.archive.open_embedded_archive.return_value = SimpleNamespace(toc=release.REQUIRED_MODULES)

    def test_accepts_all_required_modules_without_running_binary(self):
        release.check(self.root, reader=self.reader)
        self.reader.assert_called_once_with(str(self.executable))
        self.archive.open_embedded_archive.assert_called_once_with('PYZ.pyz')

    def test_rejects_each_missing_first_install_or_runtime_module(self):
        for module in release.REQUIRED_MODULES:
            with self.subTest(module=module):
                self.archive.open_embedded_archive.return_value = SimpleNamespace(
                    toc=release.REQUIRED_MODULES - {module})
                with self.assertRaisesRegex(ValueError, '缺少'):
                    release.check(self.root, reader=self.reader)

    def test_rejects_legacy_runtime_even_when_agent_help_would_work(self):
        self.archive.open_embedded_archive.return_value = SimpleNamespace(toc={'identity', 'wire', 'control'})
        with self.assertRaisesRegex(ValueError, '缺少'):
            release.check(self.root, reader=self.reader)

    def test_rejects_invalid_archive_without_exposing_its_content(self):
        self.reader.side_effect = RuntimeError('synthetic-private-path')
        with self.assertRaisesRegex(ValueError, '不是完整') as error:
            release.check(self.root, reader=self.reader)
        self.assertNotIn('synthetic-private-path', str(error.exception))

    def test_rejects_absent_or_linked_executable(self):
        self.executable.unlink()
        with self.assertRaises(ValueError):
            release.check(self.root, reader=self.reader)
        self.executable.symlink_to('/usr/bin/true')
        with self.assertRaises(ValueError):
            release.check(self.root, reader=self.reader)
        self.reader.assert_not_called()


if __name__ == '__main__':
    unittest.main()
