"""Display order of observations; does not change scanner or decision state."""
from .work_queue import RESOLVED, SEVERITY_ORDER

LABELS = ('Требуют разбора', 'Подтверждены — требуют исправления', 'Есть решение / закрыты')


def section(row):
    if row['status'] in RESOLVED:
        return 2
    if row['status'] == 'open' and row.get('verified'):
        return 1
    return 0


SORT_OPTIONS = ('severity', 'title', 'rule', 'file', 'status')


def ordered_findings(rows, sort='severity'):
    if sort not in SORT_OPTIONS:
        sort = 'severity'
    values = {
        'severity': lambda row: SEVERITY_ORDER.get(row.get('severity'), 99),
        'title': lambda row: (row.get('name') or '').casefold(),
        'rule': lambda row: (row.get('rule') or '').casefold(),
        'file': lambda row: (row.get('finding').file_path or '').casefold(),
        'status': lambda row: (row.get('status_label') or '').casefold(),
    }
    return sorted(rows, key=lambda row: (section(row), values[sort](row), row['id']))
