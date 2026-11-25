from datetime import datetime, timezone
from types import SimpleNamespace

from django.test import SimpleTestCase

from .views import (
    _commit_key,
    _current_import_ids,
    _group_runs,
    _latest_run_imports,
    _scanner_groups,
    _status,
)


def test_import(pk, test_id, build_id, scan_type, created):
    test = SimpleNamespace(scan_type=scan_type, title=scan_type)
    return SimpleNamespace(
        pk=pk,
        test_id=test_id,
        test=test,
        build_id=build_id,
        commit_hash="a" * 40,
        branch_tag="main",
        created=datetime(2026, 11, 20, 10, created, tzinfo=timezone.utc),
    )


class SecureCodeHistoryTests(SimpleTestCase):
    def test_one_commit_can_have_multiple_distinct_runs(self):
        first = test_import(1, 10, "run-first", "Semgrep JSON Report", 1)
        second = test_import(2, 11, "run-second", "Trivy Scan", 2)

        groups = _group_runs([first, second])

        self.assertEqual(len(groups), 2)
        self.assertEqual({key[0] for key in groups}, {"a" * 40})
        self.assertEqual({key[1] for key in groups}, {"run-first", "run-second"})

    def test_old_import_does_not_expose_current_findings_as_its_snapshot(self):
        older = test_import(1, 10, "run-old", "Semgrep JSON Report", 1)
        latest = test_import(2, 10, "run-latest", "Semgrep JSON Report", 2)
        current_ids = _current_import_ids([older, latest])

        self.assertEqual(current_ids, {latest.pk})
        self.assertFalse(_scanner_groups([older], current_ids)[0]["is_current"])
        self.assertTrue(_scanner_groups([latest], current_ids)[0]["is_current"])

    def test_isolated_run_keeps_its_findings_available_after_later_run(self):
        older = test_import(1, 10, "run-old", "Semgrep JSON Report", 1)
        latest = test_import(2, 11, "run-latest", "Semgrep JSON Report", 2)
        current_ids = _current_import_ids([older, latest])

        self.assertEqual(current_ids, {older.pk, latest.pk})
        self.assertTrue(_scanner_groups([older], current_ids)[0]["is_current"])
        self.assertTrue(_scanner_groups([latest], current_ids)[0]["is_current"])

    def test_latest_run_selection_keeps_all_scanners_from_that_run(self):
        older = test_import(1, 10, "run-old", "Semgrep JSON Report", 1)
        latest_sast = test_import(2, 11, "run-latest", "Semgrep JSON Report", 2)
        latest_sca = test_import(3, 12, "run-latest", "Trivy Scan", 2)

        self.assertEqual(
            {row.pk for row in _latest_run_imports([older, latest_sast, latest_sca])},
            {latest_sast.pk, latest_sca.pk},
        )

    def test_imports_without_build_ids_are_not_merged_by_sha(self):
        first = test_import(1, 10, "", "Semgrep JSON Report", 1)
        second = test_import(2, 11, "", "Gitleaks Scan", 2)

        groups = _group_runs([first, second])

        self.assertEqual(len(groups), 2)
        self.assertEqual({_commit_key(row) for row in (first, second)}, {"a" * 40})

    def test_finding_state_prefers_explicit_risk_and_duplicate_flags(self):
        self.assertEqual(
            _status(SimpleNamespace(risk_accepted=True, false_p=False, duplicate=False)),
            ("risk_accepted", "Риск принят"),
        )
        self.assertEqual(
            _status(SimpleNamespace(risk_accepted=False, false_p=False, duplicate=True, out_of_scope=False)),
            ("duplicate", "Дубликат"),
        )

    def test_metadata_does_not_attribute_importer_as_commit_author(self):
        from .views import _provenance
        row = test_import(1, 10, 'run-one', 'Semgrep JSON Report', 1)
        row.test.description = 'securecode-provenance-v1\n{"schema":1,"commit":"' + 'a' * 40 + '","author":"Анна","subject":"Fix login","pipeline_url":"javascript:alert(1)"}'
        data = _provenance(row)
        self.assertEqual(data['author'], 'Анна')
        self.assertEqual(data['subject'], 'Fix login')
        self.assertNotIn('pipeline_url', data)

    def test_delta_reports_absent_signals_without_claiming_fix(self):
        from .views import _signal_delta
        self.assertEqual(_signal_delta({'a', 'b'}, {'b', 'c'}),
                         {'new': 1, 'retained': 1, 'absent': 1})

    def test_archiving_old_report_does_not_archive_new_import_of_same_test(self):
        from .views import _archived
        old = test_import(1,10,'old','Semgrep JSON Report',1)
        new = test_import(2,10,'new','Semgrep JSON Report',2)
        old.import_settings = {'_securecode_ui_archive': {'archived': True}}
        new.import_settings = {}
        self.assertTrue(_archived([old]))
        self.assertFalse(_archived([new]))
