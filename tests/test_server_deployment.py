"""Server configuration must preserve credentials and never execute .env values."""
import importlib
from pathlib import Path
import tempfile
import unittest


class ServerDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.server = importlib.import_module('securecode.delivery.server')

    def test_initialization_is_private_and_does_not_replace_env(self):
        self.server.initialize(self.root)
        path = self.root / '.env'
        first = path.read_bytes()
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.server.initialize(self.root)
        self.assertEqual(path.read_bytes(), first)
        values = self.server.read_env(path)
        self.assertGreaterEqual(len(values['DOJO_SECRET_KEY']), 48)
        self.assertNotEqual(values['DOJO_ADMIN_PASSWORD'], values['POSTGRES_PASSWORD'])

    def test_rendered_database_password_is_url_encoded_and_rotation_rejected(self):
        self.server.initialize(self.root)
        path = self.root / '.env'
        text = path.read_text().replace('DOJO_PORT=8088', 'DOJO_PORT=8099')
        values = self.server.read_env(path)
        text = text.replace(values['POSTGRES_PASSWORD'], 'p@ss:word$123')
        path.write_text(text)
        self.server.configure(self.root)
        state = self.root / 'infra/defectdojo/.state'
        rendered = self.server.read_env(state / 'dojo.env')
        self.assertIn('p%40ss%3Aword%24123@postgres', rendered['DD_DATABASE_URL'])
        self.assertEqual(rendered['DD_CSRF_TRUSTED_ORIGINS'], 'http://127.0.0.1:8099')
        before = (state / 'postgres.env').read_bytes()
        path.write_text(text.replace('p@ss:word$123', 'new-password'))
        with self.assertRaisesRegex(ValueError, 'POSTGRES_PASSWORD'):
            self.server.configure(self.root)
        self.assertEqual((state / 'postgres.env').read_bytes(), before)

    def test_adopts_existing_credentials_instead_of_rotating_them(self):
        self.server.initialize(self.root)
        self.server.configure(self.root)
        old = self.server.read_env(self.root / '.env')
        (self.root / '.env').unlink()
        self.server.initialize(self.root)
        new = self.server.read_env(self.root / '.env')
        for key in ('POSTGRES_PASSWORD', 'DOJO_ADMIN_PASSWORD', 'DOJO_SECRET_KEY', 'DOJO_AES_KEY', 'GITLAB_ROOT_PASSWORD'):
            self.assertEqual(new[key], old[key])

    def test_invalid_port_is_rejected_before_writing_state(self):
        self.server.initialize(self.root)
        path = self.root / '.env'
        path.write_text(path.read_text().replace('DOJO_PORT=8088', 'DOJO_PORT=abc'))
        with self.assertRaises(ValueError):
            self.server.configure(self.root)
        self.assertFalse((self.root / 'infra/defectdojo/.state').exists())

    def test_env_values_are_literal_and_duplicate_keys_rejected(self):
        path = self.root / '.env'
        path.write_text('VALUE=$(touch /tmp/not-executed)\n')
        self.assertEqual(self.server.read_env(path)['VALUE'], '$(touch /tmp/not-executed)')
        path.write_text('VALUE=one\nVALUE=two\n')
        with self.assertRaises(ValueError):
            self.server.read_env(path)
