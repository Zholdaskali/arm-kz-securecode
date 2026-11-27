"""Run only in pinned scanner Python (ruamel.yaml available); output safe static metadata."""
import json
from pathlib import Path
import re
from ruamel.yaml import YAML

root = Path('/community')
yaml = YAML(typ='safe')
rules = {}
aliases = {}
count = 0
for path in sorted(p for p in root.rglob('*') if p.suffix in ('.yaml', '.yml')):
    for rule in yaml.load(path.read_text()).get('rules', []):
        rule_id = rule['id']
        key = '.'.join(path.relative_to(root).parent.parts) + '.' + rule_id
        cwes = re.findall(r'CWE-\d+', str(rule.get('metadata', {}).get('cwe', '')))
        item = dict(title=rule_id, upstream_message=str(rule.get('message', '')), cwe=', '.join(sorted(set(cwes))) or 'CWE-0',
            review='Проверьте контекст и применимость готового правила Community. Срабатывание не подтверждает уязвимость автоматически.',
            language=path.relative_to(root).parts[0], scope=rule.get('mode', 'pattern'))
        rules[key] = item
        aliases.setdefault(rule_id, []).append(item)
        count += 1
for key, values in aliases.items():
    if all(value == values[0] for value in values):
        rules.setdefault(key, values[0])
print(json.dumps(dict(version='community-a5ad1714f00c', rule_count=count, rules=rules),
                 sort_keys=True, ensure_ascii=False, separators=(',', ':')))
