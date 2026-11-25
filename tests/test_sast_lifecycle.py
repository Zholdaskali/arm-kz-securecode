import json
from pathlib import Path
import sys,tempfile,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from sast_lifecycle import capture, problem_id, transition


def report(line):
    return {'results':[{'check_id':'rule.sql','path':'/src/App.java','start':{'line':line},'end':{'line':line},'extra':{'severity':'ERROR'}}]}


class LifecycleTests(unittest.TestCase):
    def test_snapshot_edit_requires_review_even_for_line_shift(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);f=p/'App.java';f.write_text('safe();\nexecute(user);\n')
            a=capture(p,report(2))[0]
            f.write_text('// comment\nsafe();\nexecute(user);\n');b=capture(p,report(3))[0]
            self.assertNotEqual(problem_id(a,'project','main'),problem_id(b,'project','main'))
            f.write_text('// comment\nsafe();\nexecute(other);\n');c=capture(p,report(3))[0]
            self.assertNotEqual(problem_id(a,'project','main'),problem_id(c,'project','main'))
            self.assertNotIn('execute',json.dumps(a))

    def test_failure_does_not_claim_absence_or_fix(self):
        self.assertEqual(transition(True,False,False),'unknown')
        self.assertEqual(transition(True,False,True),'not_observed')
        self.assertEqual(transition(False,True,True),'returned')
        self.assertEqual(transition(True,True,True),'observed')

    def test_branch_isolation(self):
        row={'rule':'r','path':'a','context_sha256':'b'*64}
        self.assertNotEqual(problem_id(row,'p','main'),problem_id(row,'p','other'))

    def test_ambiguous_identical_fragments_are_not_merged(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'App.java').write_text('execute(user);\nexecute(user);\n')
            raw=report(1);raw['results']+=report(2)['results']
            rows=capture(p,raw)
            self.assertTrue(all(r['ambiguous'] for r in rows))
            self.assertEqual(len({problem_id(r,'p','main') for r in rows}),2)

    def test_unsupported_api_filters_cannot_bind_another_projects_test(self):
        from sast_lifecycle import bound_tests
        class Client:
            def list(self, endpoint, **kwargs):
                if endpoint=='engagements':return [{'id':1,'product':3},{'id':2,'product':4}]
                return [{'id':10,'engagement':1,'title':'same','branch_tag':'main'},
                        {'id':20,'engagement':2,'title':'same','branch_tag':'main'}]
        self.assertEqual([t['id'] for t in bound_tests(Client(),3,'same','main')],[10])

class CaseIdentityTests(unittest.TestCase):
    def test_external_source_change_invalidates_case(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'App.java').write_text('execute(user);\n'); other=p/'Input.java';other.write_text('trusted();\n')
            a=capture(p,report(1))[0]; other.write_text('request.getParameter("q");\n'); b=capture(p,report(1))[0]
            self.assertNotEqual(problem_id(a,'p','main'),problem_id(b,'p','main'))

    def test_same_region_category_combines_rules_but_not_locations(self):
        from sast_lifecycle import group_cases
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'App.java').write_text('execute(user);\nexecute(user);\n')
            raw=report(1);second=report(1)['results'][0];second['check_id']='another.sql'; raw['results'] += [second]+report(2)['results']
            for item in raw['results']:item['extra']['metadata']={'cwe':'CWE-89'}
            observations=capture(p,raw); cases=group_cases(observations,'p','main')
            self.assertEqual(len(cases),2)
            self.assertEqual(sorted(len(c['rules']) for c in cases.values()),[1,2])
            self.assertEqual(sum(len(c['evidence']) for c in cases.values()),3)

    def test_different_categories_do_not_share_decision(self):
        from sast_lifecycle import group_cases
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'App.java').write_text('execute(user);\n'); raw=report(1);second=report(1)['results'][0];second['check_id']='other'
            raw['results'][0]['extra']['metadata']={'cwe':'CWE-89'};second['extra']['metadata']={'cwe':'CWE-78'};raw['results'].append(second)
            self.assertEqual(len(group_cases(capture(p,raw),'p','main')),2)

    def test_two_calls_on_one_line_remain_independent(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'App.java').write_text('execute(a); execute(b);')
            raw=report(1);second=report(1)['results'][0]
            raw['results'][0]['start']['col']=1;raw['results'][0]['end']['col']=11
            second['start']['col']=13;second['end']['col']=23;raw['results'].append(second)
            rows=capture(p,raw)
            self.assertEqual(len(rows),2)
            self.assertEqual(len({problem_id(r,'p','main') for r in rows}),2)
