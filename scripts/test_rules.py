"""Run all local language-rule regression packs, without executing fixture code."""
import argparse
import sys

from language_profiles import PROFILES
from test_java_rules import ROOT, run


def run_all():
    results = {name: run(name) for name in PROFILES}
    results['java-priority'] = run('java', 'priority')
    folder = ROOT / 'reports'
    lines = ['# Регрессии языковых правил', '', '| Профиль | Статус | Отчёт |', '| --- | --- | --- |']
    for name, code in results.items():
        directory = name if name == 'java-priority' else name + '-rules'
        lines.append(f'| {name} | {"ПРОЙДЕН" if code == 0 else "НЕ ПРОЙДЕН"} | [{name}]({directory}/coverage.md) |')
    lines += ['', 'Проверены синтетические примеры. Это не доказательство полноты обнаружения в реальных проектах.', '']
    output = folder / 'rules-coverage.md'
    output.write_text('\n'.join(lines))
    output.chmod(0o600)
    return max(results.values())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--language', choices=['all', *PROFILES], default='all')
    parser.add_argument('--java-profile', choices=['standard', 'priority'], default='standard')
    args = parser.parse_args()
    if args.java_profile == 'priority' and args.language != 'java':
        parser.error('priority requires --language java')
    sys.exit(run_all() if args.language == 'all' else run(args.language, args.java_profile))
