import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location(
    'desktop_features', Path(__file__).resolve().parents[1] / 'scripts/check-desktop-features.py')
features = importlib.util.module_from_spec(spec)
spec.loader.exec_module(features)


class NativeBrowserFeatures(unittest.TestCase):
    def metadata(self, frame, native):
        return {'packages': [{'id': 'a', 'name': 'eframe'}, {'id': 'b', 'name': 'egui-winit'}],
                'resolve': {'nodes': [{'id': 'a', 'features': frame}, {'id': 'b', 'features': native}]}}

    def test_rejects_egui_events_without_platform_browser_handler(self):
        self.assertFalse(features.check(self.metadata(['glow'], ['x11'])))
        self.assertFalse(features.check(self.metadata(['links'], ['links'])))
        self.assertFalse(features.check({'packages': [], 'resolve': {'nodes': []}}))

    def test_requires_resolved_native_link_and_browser_features(self):
        self.assertTrue(features.check(self.metadata(['glow', 'links'], ['x11', 'links', 'webbrowser'])))

    def test_build_check_fails_closed_when_cargo_cannot_run(self):
        with patch.object(features.subprocess, 'run', side_effect=FileNotFoundError('private-tool-path')), \
                patch.object(features.sys, 'stderr', new_callable=io.StringIO) as error:
            self.assertEqual(features.main(), 1)
        self.assertIn('Cargo', error.getvalue())
        self.assertNotIn('private-tool-path', error.getvalue())

    def test_build_check_rejects_invalid_metadata(self):
        with patch.object(features.subprocess, 'run', return_value=Mock(returncode=0, stdout=b'bad-json')), \
                patch.object(features.sys, 'stderr', new_callable=io.StringIO):
            self.assertEqual(features.main(), 1)


if __name__ == '__main__':
    unittest.main()
