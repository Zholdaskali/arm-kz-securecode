import unittest
from .work_queue import summarize, signal_key


def item(run, line=12, severity='Medium', scanner='sast', branch='main', status='open', verified=False):
    return dict(product=3, branch=branch, scanner=scanner, rule='rule.one', file='App.py',
                line=line, component='', version='', run=run, severity=severity,
                status=status, verified=verified, id=1)


class QueueTests(unittest.TestCase):
    def test_twenty_reports_become_one_group_with_twenty_occurrences(self):
        rows=[item(str(i)) for i in range(20)]
        result=summarize(rows,{(3,'main','sast'):'19'})
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['occurrences'],20)
        self.assertFalse(result[0]['is_new'])

    def test_old_absent_signal_does_not_remain_in_current_queue(self):
        self.assertEqual(summarize([item('old')],{(3,'main','sast'):'new'}),[])

    def test_different_projects_branches_and_locations_do_not_merge(self):
        self.assertNotEqual(signal_key(item('one')),signal_key(item('two',line=13)))
        self.assertNotEqual(signal_key(item('one')),signal_key(item('two',branch='feature')))

    def test_secret_and_confirmed_findings_take_priority(self):
        rows=[item('now'),item('now',line=13,scanner='secrets'),item('now',line=14,verified=True)]
        result=summarize(rows,{(3,'main','sast'):'now',(3,'main','secrets'):'now'})
        self.assertEqual(sum(r['priority'] for r in result),2)

    def test_decision_on_old_snapshot_does_not_suppress_new_occurrence(self):
        result=summarize([item('old',status='false_positive'),item('new')],{(3,'main','sast'):'new'})
        self.assertEqual(result[0]['status'],'open')

    def test_confirmed_open_problem_is_not_lost_when_new_scan_misses_it(self):
        result=summarize([item('old',verified=True)],{(3,'main','sast'):'new'})
        self.assertEqual(len(result),1)
        self.assertTrue(result[0]['priority'])
        self.assertTrue(result[0]['not_seen_latest'])

    def test_signal_count_uses_current_records_not_twenty_runs(self):
        rows=[dict(item(str(i)),id=i) for i in range(20)]
        rows.append(dict(item('19'),id=100))
        group=summarize(rows,{(3,'main','sast'):'19'})[0]
        self.assertEqual(group['signal_count'],2)
        self.assertEqual(group['occurrences'],20)

    def test_confirmed_but_absent_has_zero_current_signals(self):
        group=summarize([item('old',verified=True)],{(3,'main','sast'):'new'})[0]
        self.assertEqual(group['signal_count'],0)


    def test_sca_cves_do_not_merge_when_parser_rule_is_same(self):
        rows=[dict(item('now',scanner='sca'),id=1,component='g:lib',version='1',cve='CVE-2025-10001'),dict(item('now',scanner='sca'),id=2,component='g:lib',version='1',cve='CVE-2025-10002')]
        result=summarize(rows,{(3,'main','sca'):'now'})
        self.assertEqual(len(result),2)
