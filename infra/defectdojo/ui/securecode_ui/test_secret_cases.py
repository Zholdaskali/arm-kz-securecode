import unittest
from .secret_cases import secret_case_map


def row(id,guard='a',branch='main',line=2,reviewed=False,policy='v1'):
    return dict(id=id,guard=guard,branch=branch,line=line,policy=policy,rule='aws',path='a.properties',hash='same',reviewed=reviewed)


class SecretCasesTests(unittest.TestCase):
    def test_reviewed_occurrence_is_shared_with_repeat(self):
        self.assertEqual(secret_case_map([row(1,reviewed=True),row(2)]),{1:1,2:1})

    def test_context_branch_location_or_policy_change_needs_new_review(self):
        for change in [dict(guard='b'),dict(branch='feature'),dict(line=3),dict(policy='v2')]:
            self.assertEqual(secret_case_map([row(1,reviewed=True),row(2,**change)]),{1:1,2:2})

    def test_missing_identity_never_inherits_decision(self):
        self.assertEqual(secret_case_map([row(1,guard='',reviewed=True),row(2,guard='')]),{})

    def test_multiple_reviewed_records_fail_closed(self):
        self.assertEqual(secret_case_map([row(1,reviewed=True),row(2,reviewed=True)]),{})
