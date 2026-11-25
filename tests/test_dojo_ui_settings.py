import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

SETTINGS = Path(__file__).resolve().parents[1] / 'infra/defectdojo/ui/local_settings.py'
FINDINGS_TEMPLATE = Path(__file__).resolve().parents[1] / 'infra/defectdojo/ui/templates/dojo/findings_list_snippet.html'


class DojoUISettingsTests(unittest.TestCase):
    def configure(self, enabled):
        self.assertTrue(SETTINGS.exists(), 'Missing reversible simple UI settings')
        directories = ['/app/dojo/templates']
        settings = {'TEMPLATES': [{'DIRS': directories, 'OPTIONS': {
            'loaders': [('cached.Loader', [('filesystem.Loader', directories)])]}}]}
        django_urls = types.ModuleType('django.urls')
        django_urls.include = lambda value: ('include', value)
        django_urls.path = lambda *args, **kwargs: ('path', args, kwargs)
        django = types.ModuleType('django')
        django.urls = django_urls
        original_path = list(sys.path)
        try:
            with patch.dict(os.environ, {'DD_SECURECODE_SIMPLE_UI': enabled}), patch.dict(
                    sys.modules, {'django': django, 'django.urls': django_urls}):
                exec(compile(SETTINGS.read_text(), str(SETTINGS), 'exec'), settings)
        finally:
            sys.path[:] = original_path
        return settings, directories

    def test_override_precedes_native_templates_in_shared_loader_list(self):
        settings, dirs = self.configure('true')
        self.assertEqual(dirs, ['/app/securecode-ui/templates', '/app/dojo/templates'])
        self.assertIs(dirs, settings['TEMPLATES'][0]['OPTIONS']['loaders'][0][1][0][1])
        self.assertEqual(settings['EXTRA_URL_PATTERNS'][0][1][1][1], 'securecode_ui.urls')

    def test_report_timezone_is_explicit_and_uses_almaty(self):
        settings, _ = self.configure('true')
        self.assertEqual(settings.get('TIME_ZONE'), 'Asia/Almaty')
        for name in ('project', 'commit', 'run', 'checks', 'projects'):
            template = SETTINGS.parent / 'templates/securecode' / (name + '.html')
            text = template.read_text()
            self.assertIn('timezone:"Asia/Almaty"', text, name)
            self.assertIn('UTC+5', text, name)

    def test_disabled_mode_preserves_original_templates(self):
        settings, dirs = self.configure('false')
        self.assertEqual(dirs, ['/app/dojo/templates'])
        self.assertNotIn('EXTRA_URL_PATTERNS', settings)

    def test_findings_override_keeps_native_datatables_columns(self):
        template = FINDINGS_TEMPLATE.read_text()
        self.assertNotIn('source_version', template)
        self.assertNotIn('row.source_version', template)
        self.assertIn('{{ block.super }}', template)
        self.assertIn("'used_ransomware'", template)


if __name__ == '__main__':
    unittest.main()
