from pathlib import Path
import sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from finding_guidance import mitigation


class MitigationTests(unittest.TestCase):
    def test_sql_gives_parameterization_guidance_not_a_workflow_instruction(self):
        text=mitigation('sql',{'cwe':'CWE-89'})
        self.assertIn('параметр',text.lower())
        self.assertNotIn('оформите решение',text)
    def test_unknown_rule_does_not_invent_a_fix(self):
        self.assertIn('исходное пояснение',mitigation('unknown',{}).lower())
