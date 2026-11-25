import unittest
from .signal_decisions import case_index


class SignalDecisionTests(unittest.TestCase):
    def test_exact_fragment_and_rule_resolve_to_case(self):
        links=[dict(rule='sql',path='A.java',line=4,finding_id=10)]
        self.assertEqual(case_index(links,{10})[('sql','A.java',4)],10)
        self.assertNotIn(('sql','B.java',4),case_index(links,{10}))

    def test_ambiguous_or_inaccessible_case_has_no_decision(self):
        a=dict(rule='sql',path='A.java',line=4,finding_id=10)
        b=dict(a,finding_id=11)
        self.assertEqual(case_index([a,b],{10,11}),{})
        self.assertEqual(case_index([dict(a,ambiguous=True)],{10}),{})
        self.assertEqual(case_index([a],set()),{})

    def test_duplicate_observations_of_same_case_are_not_ambiguous(self):
        a=dict(rule='sql',path='A.java',line=4,finding_id=10)
        self.assertEqual(case_index([a,a],{10})[('sql','A.java',4)],10)
