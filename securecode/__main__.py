"""Public CLI. Run from the repository root: python3 -m securecode <command>."""
import argparse
import runpy
import sys

COMMANDS = {
    'scan': 'securecode.scanning.run_scan',
    'check': 'securecode.application.check_application',
    'ci-scan': 'securecode.application.ci_scan',
    'gate': 'securecode.gate.ci_gate',
    'report': 'securecode.reporting.render_report',
    'normalize': 'securecode.findings.normalize_results',
    'publish': 'securecode.application.ci_publish',
    'dojo-import': 'securecode.integrations.defectdojo.dojo_import',
    'setup-engine': 'securecode.rules.setup_opengrep',
    'setup-rules': 'securecode.rules.setup_community_rules',
    'release': 'securecode.delivery.release_bundle',
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=COMMANDS)
    if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help'):
        parser.parse_args()
        return
    args = parser.parse_args(sys.argv[1:2])
    sys.argv = [sys.argv[0] + ' ' + args.command, *sys.argv[2:]]
    runpy.run_module(COMMANDS[args.command], run_name='__main__')


if __name__ == '__main__':
    main()
