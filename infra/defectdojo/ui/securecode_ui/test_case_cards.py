import unittest
from .case_cards import summarize_cases

class CaseCardTests(unittest.TestCase):
    def row(self,pk,status='open',**values):
        return dict(id=pk,product=1,branch='main',scanner='sast',scanner_label='SAST',category='CWE-89',rule='sql',status=status,signal_count=1,**values)
    def test_parent_never_transfers_decision(self):
        rows=[self.row(1,'false_positive'),self.row(2)]
        card=summarize_cases(rows)[0]
        self.assertEqual(card['open'],1)
        self.assertEqual([r['status'] for r in card['cases']],['false_positive','open'])
        self.assertNotIn('decision',card)
    def test_categories_projects_branches_stay_separate(self):
        rows=[self.row(1),dict(self.row(2),product=2),dict(self.row(3),branch='feature'),dict(self.row(4),category='CWE-78')]
        self.assertEqual(len(summarize_cases(rows)),4)
