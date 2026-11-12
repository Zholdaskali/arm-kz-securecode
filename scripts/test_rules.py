"""Run all local language-rule regression packs, without executing fixture code."""
import argparse
import sys

from language_profiles import PROFILES
from test_java_rules import ROOT, run


def run_all():
    results = {name: run(name) for name in PROFILES}
    folder = ROOT / 'reports'
    lines = ['# Регрессии языковых правил', '', '| Профиль | Статус | Отчёт |', '| --- | --- | --- |']
    for name, code in results.items():
        lines.append(f'| {name} | {"ПРОЙДЕН" if code == 0 else "НЕ ПРОЙДЕН"} | [{name}]({name}-rules/coverage.md) |')
    lines += ['', 'Проверены синтетические примеры. Это не доказательство полноты обнаружения в реальных проектах.', '']
    output = folder / 'rules-coverage.md'
    output.write_text('\n'.join(lines))
    output.chmod(0o600)
    return max(results.values())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--language', choices=['all', *PROFILES], default='all')
    args = parser.parse_args()
    sys.exit(run_all() if args.language == 'all' else run(args.language))
