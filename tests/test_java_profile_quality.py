import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from java_profile_quality import evaluate


def hit(rule, case, cwe='CWE-89'):
    return dict(check_id='rules.community.' + rule, path='/src/' + case + '.java',
                extra=dict(metadata=dict(cwe=[cwe])))


class JavaProfileQualityTests(unittest.TestCase):
    def test_duplicate_locations_do_not_inflate_labeled_cases(self):
        rule='java.spring.sqli'
        result=evaluate([rule], {'Bad':('sqli',True),'Good':('sqli',False)},
                        {'results':[hit(rule,'Bad'),hit(rule,'Bad'),hit(rule,'Good')],'errors':[]}, {}, set())
        row=result['rules'][0]
        self.assertEqual((row['benchmark_tp_cases'],row['benchmark_fp_cases']),(1,1))
        self.assertEqual(row['decision'],'review')

    def test_missing_or_unrelated_labels_are_not_false_positives(self):
        rule='java.spring.sqli'
        result=evaluate([rule], {'Good':('xss',False)}, {'results':[hit(rule,'Good')],'errors':[]}, {},set())
        row=result['rules'][0]
        self.assertEqual(row['benchmark_fp_cases'],0)
        self.assertEqual(row['benchmark_unscored_cases'],1)
        self.assertEqual(row['benchmark_evidence'],'unscored')

    def test_no_hits_means_unmeasured_not_a_clean_rule(self):
        result=evaluate(['java.foo'],{}, {'results':[],'errors':[]},{},set())
        self.assertEqual(result['rules'][0]['benchmark_evidence'],'unmeasured')
        self.assertEqual(result['rules'][0]['decision'],'review')

    def test_partial_real_project_is_visible_and_never_labeled_safe(self):
        rule='java.spring.sqli'
        real={'project':{'results':[hit(rule,'Any')],'errors':[{'type':'PartialParsing'}]}}
        result=evaluate([rule],{}, {'results':[],'errors':[]},real,set())
        self.assertEqual(result['projects']['project']['status'],'partial')
        self.assertEqual(result['rules'][0]['project_findings']['project'],1)
        self.assertNotIn('project_true_positives',result['rules'][0])

    def test_blocking_policy_is_explicit_not_inferred_from_benchmark(self):
        rule='java.foo'
        row=evaluate([rule],{}, {'results':[],'errors':[]},{},{rule})['rules'][0]
        self.assertEqual(row['decision'],'reviewed_policy')

    def test_overlapping_rules_have_no_exclusive_credit(self):
        a,b='java.first','java.second'
        result=evaluate([a,b],{'Bad':('sqli',True)},
                        {'results':[hit(a,'Bad'),hit(b,'Bad')],'errors':[]},{},set())
        for row in result['rules']:
            self.assertEqual(row['benchmark_tp_cases'],1)
            self.assertEqual(row['exclusive_tp_cases'],0)
