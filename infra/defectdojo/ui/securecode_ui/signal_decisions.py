"""Resolve observation links without transferring decisions across fragments."""
from collections import defaultdict


def case_index(links, allowed_ids):
    candidates = defaultdict(set)
    ambiguous = set()
    for link in links:
        key = (link.get('rule'), link.get('path'), link.get('line'))
        if link.get('ambiguous'):
            ambiguous.add(key)
        case_id = link.get('finding_id')
        if case_id in allowed_ids:
            candidates[key].add(case_id)
        else:
            ambiguous.add(key)
    return {key: next(iter(ids)) for key, ids in candidates.items()
            if len(ids) == 1 and key not in ambiguous}
