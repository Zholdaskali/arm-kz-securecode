import importlib.util
from pathlib import Path
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))

class JavaGateEvaluationTests(unittest.TestCase):
    def test_misses_and_false_positives_cannot_approve_a_rule(self):
        spec=importlib.util.spec_from_file_location('java_gate_test',Path(__file__).resolve().parents[1]/'scripts/test_java_gate.py')
        self.assertTrue(Path(spec.origin).exists(),'Missing repeatable acceptance test')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        cases=[{'file':'Danger.java','rule':'rule','unsafe':True},{'file':'Safe.java','rule':'rule','unsafe':False}]
        raw={'results':[{'check_id':'rule','path':'/src/Safe.java'}]}
        result=m.measure(raw,cases)['rule']
        self.assertEqual(result,{'tp':0,'fn':1,'fp':1,'tn':0})
