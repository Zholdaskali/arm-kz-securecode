# DefectDojo SecureCode UI

The optional UI extension is served by the existing DefectDojo Django application (pinned to
3.5.102). It adds project, commit, import-run, and current-finding pages under `/securecode/`;
it does not add a separate service, database, or migration.

## Run locally

From the SecureCode project directory:

```sh
docker compose -f infra/defectdojo/compose.yaml up -d
```

The existing named PostgreSQL, media, and queue volumes are retained. The UI is at
`http://localhost:8088/securecode/projects/`. After changing mounted UI files, restart only
the Django service to reload settings and routes:

```sh
docker compose -f infra/defectdojo/compose.yaml restart uwsgi
```

Set `SECURECODE_SIMPLE_UI=false` in the Compose environment to disable the override.

## Data and limitations

- Overview charts use only data visible under native DefectDojo permissions. Severity and
  scanner charts count unresolved groups in the current work queue; coverage shows the latest
  published state per project's default branch; activity counts distinct published runs for the
  last 14 days. They are operational summaries, not a finding-count trend or security rating.
- The project list is restricted to non-archived products of the `SecureCode` product type
  and filtered through DefectDojo's `Product_View` permission. Import timestamps and finding
  counts are also limited to Tests and Findings visible to the current user.
- Commit, branch, run/build ID, and import timestamps come from `Test_Import`; each run is
  identified by its recorded build ID, not by SHA alone. New imports include the run ID in each
  scanner Test title, so a later push creates separate Tests rather than updating an earlier
  run's findings. Deduplication across the branch engagement is disabled to keep those reports
  independent. Re-importing the same run updates only that run's Tests. Tests and Findings are
  checked with the native `Test_View` and `Finding_View` permissions.
- The displayed date is when DefectDojo recorded the import, not a scan start time.
  SecureCode's current importer does not persist the Git commit author, `fast`/`full` profile,
  or GitLab Pipeline ID in DefectDojo fields.
- Finding status can still be changed by DefectDojo users. Scans imported before per-run Tests
  were introduced reused Tests, so their exact historical finding snapshots remain unavailable;
  the UI labels those older results accordingly. New run reports remain separate from later
  pushes and can be opened directly from the Checks list without reading a Run ID.
- The Checks list is newest-first, searchable by project/commit/branch, and paginated at 50 runs
  per page. Separate scanner Tests increase DefectDojo record volume (three Tests for a full
  Semgrep/Trivy/Gitleaks run) and are retained without automatic expiry; the project count is
  based on the latest imported run only.
- Rollout: the UI changes take effect after restarting `uwsgi`. Per-run finding isolation takes
  effect only after CI uses a SecureCode tool revision containing the updated `scripts/dojo_import.py`;
  this workspace change does not publish that revision or trigger a scan. Until then, new CI imports
  continue using the tool version already pinned by the pipeline.
- Only imports present in DefectDojo are shown. GitLab Merge Request scans skipped by the
  protected-default-branch publisher are not represented.
- Scanner groups are derived from actual Test Import records. A scanner absent from the
  import history is not represented as a clean or empty scan. Gitleaks results omit finding
  descriptions and display a generic issue name to avoid exposing secret values.
- The global Findings menu remains available as a secondary navigation item. The complete
  native DefectDojo menu remains expandable. Administration shortcuts use DefectDojo's
  `has_configuration_permission` checks; System Settings and Celery Status follow the
  pinned 3.5.102 native `is_superuser` gate.

## Checks

Run the local settings tests from the project directory:

```sh
python3 tests/test_dojo_ui_settings.py
```

With the Compose stack running, validate Django settings and the active template overrides:

```sh
docker compose -f infra/defectdojo/compose.yaml exec -T uwsgi python manage.py check
docker compose -f infra/defectdojo/compose.yaml exec -T uwsgi python manage.py test securecode_ui.tests
docker compose -f infra/defectdojo/compose.yaml exec -T uwsgi python manage.py shell -c \
  'from django.template.loader import get_template; [get_template(n) for n in ("base.html", "dojo/findings_list_snippet.html", "securecode/projects.html", "securecode/project.html", "securecode/commit.html", "securecode/run.html", "securecode/checks.html", "securecode/findings.html")]'
```
