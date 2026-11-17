import os
from pathlib import Path
import unittest
from unittest.mock import patch

SETTINGS = Path(__file__).resolve().parents[1] / 'infra/defectdojo/ui/local_settings.py'


class DojoUISettingsTests(unittest.TestCase):
    def configure(self, enabled):
        self.assertTrue(SETTINGS.exists(), 'Missing reversible simple UI settings')
        directories = ['/app/dojo/templates']
        settings = {'TEMPLATES': [{'DIRS': directories, 'OPTIONS': {
            'loaders': [('cached.Loader', [('filesystem.Loader', directories)])]}}]}
        with patch.dict(os.environ, {'DD_SECURECODE_SIMPLE_UI': enabled}):
            exec(compile(SETTINGS.read_text(), str(SETTINGS), 'exec'), settings)
        return settings, directories

    def test_override_precedes_native_templates_in_shared_loader_list(self):
        settings, dirs = self.configure('true')
        self.assertEqual(dirs, ['/app/securecode-ui/templates', '/app/dojo/templates'])
        self.assertIs(dirs, settings['TEMPLATES'][0]['OPTIONS']['loaders'][0][1][0][1])

    def test_disabled_mode_preserves_original_templates(self):
        _, dirs = self.configure('false')
        self.assertEqual(dirs, ['/app/dojo/templates'])


if __name__ == '__main__':
    unittest.main()
