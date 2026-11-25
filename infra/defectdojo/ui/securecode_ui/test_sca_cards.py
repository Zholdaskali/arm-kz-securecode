import unittest
from .case_cards import summarize_cases

class ScaCardTests(unittest.TestCase):
    def row(self,i,cve='CVE-2025-10001',**extra):
        return dict(id=i,product=1,branch='main',scanner='sca',scanner_label='Trivy',component='g:library',version='1.0',ecosystem='maven',cve=cve,rule=cve,file='pom.xml',status='open',severity='High',signal_count=1,**extra)
    def test_many_cves_one_component_and_independent_decisions(self):
        rows=[self.row(1),dict(self.row(2,'CVE-2025-10002'),status='false_positive'),dict(self.row(3),file='module/pom.xml')]
        cards=summarize_cases(rows)
        self.assertEqual(len(cards),1)
        c=cards[0];self.assertEqual(c['cve_count'],2);self.assertEqual(c['place_count'],2);self.assertEqual(c['signals'],3)
        self.assertEqual(c['open'],2);self.assertEqual(c['max_severity'],'High')
        self.assertEqual(c['cases'][1]['status'],'false_positive')
    def test_project_version_ecosystem_and_branch_isolation(self):
        rows=[self.row(1),dict(self.row(2),version='2.0'),dict(self.row(3),ecosystem='npm'),dict(self.row(4),product=2),dict(self.row(5),branch='other')]
        self.assertEqual(len(summarize_cases(rows)),5)
    def test_missing_component_metadata_does_not_merge(self):
        rows=[dict(self.row(i),component='',version='') for i in [1,2]]
        self.assertEqual(len(summarize_cases(rows)),2)
