import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'analyzers/java/JavaContext.java'


class JavaContextTests(unittest.TestCase):
    def check_case(self, call, guard='taskId', comment_only=False, external_type=False, overloaded=False, explicit_fields=False, shadow_receiver=None):
        code = '''class Controller {
          private Service service;
          @PreAuthorize("@access.canAccess(#GUARD, authentication)")
          Object download(@PathVariable UUID taskId, @PathVariable UUID fileId) {
            return CALL;
          }
        }
        class Service {
          private FileRepository repository;
          Object load(UUID id) { return repository.findById(id); }
          Object load(UUID taskId, UUID id) { return repository.findByIdAndTaskId(id, taskId); }
        }'''.replace('GUARD', guard).replace('CALL', call)
        if comment_only:
            code = '/* ' + code + ' */ class Empty {}'
        if external_type:
            code = code.replace('private Service service;', 'private external.Service service;')
        if overloaded:
            code = code.replace('private FileRepository repository;',
                'private FileRepository repository; Object load(String id) { return repository.findById(id); }')
        if explicit_fields:
            code = code.replace('service.load(', 'this.service.load(').replace('return repository.', 'return this.repository.')
        if shadow_receiver == 'service':
            code = code.replace('return service.load(fileId);',
                'OtherService service = new OtherService(); return service.load(fileId);')
        if shadow_receiver == 'repository':
            code = code.replace('return repository.findById(id);',
                'OtherRepository repository = new OtherRepository(); return repository.findById(id);')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'Case.java').write_text(code)
            result = subprocess.run(['java', '-Xmx256m', str(SOURCE), str(p)],
                                    capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

    def test_traces_independent_child_lookup_across_classes(self):
        data = self.check_case('service.load(fileId)')
        self.assertEqual(len(data['findings']), 1)
        finding = data['findings'][0]
        self.assertEqual(finding['checked_parameter'], 'taskId')
        self.assertEqual(finding['loaded_parameter'], 'fileId')
        self.assertEqual(finding['callee'], 'Service.load')

    def test_child_guard_and_parent_binding_do_not_match(self):
        self.assertEqual(self.check_case('service.load(fileId)', guard='fileId')['findings'], [])
        self.assertEqual(self.check_case('service.load(taskId, fileId)')['findings'], [])

    def test_comments_are_not_executable_methods(self):
        self.assertEqual(self.check_case('service.load(fileId)', comment_only=True)['findings'], [])

    def test_unresolved_types_and_overloads_are_not_guessed(self):
        for data in [self.check_case('service.load(fileId)', external_type=True),
                     self.check_case('service.load(fileId)', overloaded=True)]:
            self.assertEqual(data['findings'], [])
            self.assertEqual(data['unresolved_calls'], 1)

    def test_parse_error_is_not_a_clean_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'Broken.java').write_text('class Broken { void broken( {')
            r = subprocess.run(['java', '-Xmx256m', str(SOURCE), str(p)], capture_output=True, text=True, timeout=45)
            self.assertEqual(r.returncode, 2)
            data = json.loads(r.stdout)
            self.assertEqual(data['status'], 'incomplete')
            self.assertGreater(data['parse_errors'], 0)

    def test_explicit_this_fields_preserve_the_authorization_chain(self):
        data = self.check_case('service.load(fileId)', explicit_fields=True)
        self.assertEqual(len(data['findings']), 1)
        self.assertEqual(data['findings'][0]['callee'], 'Service.load')
        self.assertEqual(self.check_case('service.load(fileId)', guard='fileId', explicit_fields=True)['findings'], [])
        self.assertEqual(self.check_case('service.load(taskId, fileId)', explicit_fields=True)['findings'], [])

    def test_shadowed_receiver_is_not_bound_to_an_unrelated_field(self):
        for receiver in ('service', 'repository'):
            with self.subTest(receiver=receiver):
                data = self.check_case('service.load(fileId)', shadow_receiver=receiver)
                self.assertEqual(data['findings'], [])
                self.assertEqual(data['unresolved_calls'], 1)
