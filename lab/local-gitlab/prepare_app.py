"""Plant inert scanner fixtures into an imported Django checkout; never execute them."""
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]


def prepare(app, tool):
    folder = app / 'securecode_lab_cases'
    folder.mkdir(exist_ok=True)
    shutil.copyfile(ROOT/'lab/local-gitlab/sast-scope.json', app/'.securecode-sast-scope.json')
    folder.joinpath('positive.py').write_text('''# Synthetic scanner fixtures. Never import or execute.
import hashlib, pickle, tempfile, subprocess, requests, yaml, flask

def dynamic(value):
    return eval(value)
def deserialize(value):
    return pickle.loads(value)
def yaml_input(value):
    return yaml.unsafe_load(value)
def shell(value):
    return subprocess.run(value, shell=True)
def tls(url):
    return requests.get(url, verify=False)
def digest(value):
    return hashlib.md5(value).hexdigest()
def temporary():
    return tempfile.mktemp()
def sql(cursor):
    value = flask.request.args.get("id")
    return cursor.execute("SELECT * FROM records WHERE id=" + value)
''')
    folder.joinpath('negative.py').write_text('''# Safe comparison examples; never executed by this lab.
import hashlib, json, tempfile, subprocess, requests, yaml
def deserialize(value):
    return json.loads(value)
def yaml_input(value):
    return yaml.safe_load(value)
def shell(value):
    return subprocess.run(["printf", "%s", value], shell=False)
def tls(url):
    return requests.get(url, verify=True)
def digest(value):
    return hashlib.sha256(value).hexdigest()
def temporary():
    return tempfile.TemporaryFile()
def sql(cursor, value):
    return cursor.execute("SELECT * FROM records WHERE id=%s", (value,))
''')
    for src in ['pom.xml', 'config/application.properties']:
        shutil.copyfile(ROOT / 'tests/fixtures/production-like' / src, folder / Path(src).name)
    # Independent expected signals. Empty selectors preserve a known coverage gap.
    expected = {'semgrep_checks': [
        {'name': 'dynamic evaluation', 'rule_ids': ['python.lang.security.audit.eval-detected']},
        {'name': 'pickle deserialization', 'rule_ids': ['python.lang.security.deserialization.avoid-pickle']},
        {'name': 'unsafe YAML', 'rule_ids': ['python.lang.security.deserialization.avoid-pyyaml-load']},
        {'name': 'shell enabled', 'rule_ids': ['python.lang.security.audit.subprocess-shell-true']},
        {'name': 'TLS verification disabled', 'rule_ids': ['python.requests.security.disabled-cert-validation']},
        {'name': 'weak hash', 'rule_ids': ['python.lang.security.insecure-hash-algorithm-md5']},
        {'name': 'insecure tempfile (no Community selector)', 'rule_ids': []},
        {'name': 'SQL user input', 'rule_ids': ['python.flask.security.injection.tainted-sql-string']},
    ]}
    folder.joinpath('expected.json').write_text(json.dumps(expected, indent=2))
    app.joinpath('.gitlab-ci.yml').write_text('''stages: [test]
workflow:
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS'
      when: never
    - if: '$CI_COMMIT_BRANCH'
securecode:
  tags: [securecode-local]
  resource_group: securecode-local
  interruptible: false
  stage: test
  timeout: 30 minutes
  variables:
    PROFILE: full
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
      variables:
        PROFILE: fast
    - when: on_success
  script:
    - |
      set -eu
      umask 077
      export PATH="/usr/local/bin:/opt/homebrew/bin:$PATH"
      export SECURECODE_TOOL=TOOL_PATH
      output=$(mktemp -d)
      trap 'rm -rf "$output"' EXIT
      status=0
      python3 "$SECURECODE_TOOL/scripts/setup_opengrep.py"
      python3 "$SECURECODE_TOOL/scripts/setup_community_rules.py"
      python3 "$SECURECODE_TOOL/scripts/ci_scan.py" --project-root "$CI_PROJECT_DIR" --output "$output" --profile "$PROFILE" --mode report --sast-scope-file .securecode-sast-scope.json || status=$?
      python3 "$SECURECODE_TOOL/scripts/ci_publish.py" --reports "$SECURECODE_TOOL/reports" --output "$output" || status=2
      mkdir -p .securecode-reports
      for name in review.md run.json gate.md gate-findings.json controls-kz.md controls-kz.json dojo-import.json central-report.json central-report.html; do
        if [ -f "$output/$name" ]; then cp "$output/$name" .securecode-reports/; fi
      done
      python3 "$SECURECODE_TOOL/lab/local-gitlab/check_traps.py" --reports "$SECURECODE_TOOL/reports" --expected "$CI_PROJECT_DIR/securecode_lab_cases/expected.json" --output .securecode-reports/traps.md --profile "$PROFILE" --allow-known-gaps || status=$?
      exit "$status"
  artifacts:
    when: always
    access: developer
    expire_in: 7 days
    paths: [.securecode-reports/]
'''.replace('TOOL_PATH', "'" + str(tool).replace("'", "'\"'\"'") + "'"))
    folder.joinpath('README.md').write_text('# Synthetic fixtures\n\nNever execute or build these examples. No real credentials.\n')


if __name__ == '__main__':
    prepare(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
