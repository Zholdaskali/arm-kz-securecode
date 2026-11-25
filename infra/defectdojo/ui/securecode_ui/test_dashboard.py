import unittest
from datetime import date, datetime, timezone
from types import SimpleNamespace

from .dashboard import (
    activity_chart,
    coverage_chart,
    metrics,
    project_state,
    scanner_chart,
    severity_chart,
)


class DashboardTests(unittest.TestCase):
    def test_company_analytics_rank_actual_open_groups_not_occurrences(self):
        from .dashboard import company_analytics
        def row(pk,project,level,status='open',**extra):
            return dict(id=pk,product=project,project_name='Project '+str(project),
                        severity=level,status=status,verified=False,priority=level in ('High','Critical'),
                        rule='rule-a',scanner='sast',title='Review source',url='/problem/'+str(pk),
                        occurrences=100,**extra)
        groups=[row(1,1,'Medium'),row(2,2,'Critical'),row(3,2,'High'),row(4,1,'Critical','false_positive')]
        result=company_analytics(groups)
        self.assertEqual([r['id'] for r in result['top_problems']],[2,3,1])
        self.assertEqual(result['top_projects'][0]['product'],2)
        self.assertEqual(result['top_rules'][0]['count'],3)
        self.assertEqual(result['statuses']['total'],4)
        self.assertEqual(result['reviewed'],1)

    def test_company_analytics_empty_and_publication_comparison(self):
        from .dashboard import company_analytics
        result=company_analytics([], [{'count':2}]*7+[{'count':3}]*7)
        self.assertEqual(result['top_problems'],[])
        self.assertEqual(result['reviewed_percent'],0)
        self.assertEqual(result['last_week'],21)
        self.assertEqual(result['previous_week'],14)
        self.assertEqual(result['publication_delta'],7)

    def test_expired_risk_under_review_is_not_counted_as_review_complete(self):
        from .dashboard import company_analytics
        result=company_analytics([dict(status='under_review',severity='High',verified=True,
            priority=True,product=1,scanner='sast',rule='r',id=1)])
        self.assertEqual(result['reviewed'],0)
        self.assertEqual(next(r['count'] for r in result['statuses']['segments'] if r['key']=='unreviewed'),1)

    def test_counts_are_current_groups_not_history(self):
        groups=[{'product':3,'priority':True,'verified':False,'status':'open','is_new':False,'occurrences':20},
                {'product':3,'priority':False,'verified':False,'status':'open','is_new':True,'occurrences':1}]
        result=metrics(groups)
        self.assertEqual(result['priority'],1)
        self.assertEqual(result['review'],1)
        self.assertEqual(result['new'],1)
        self.assertEqual(result['open'],2)

    def test_fixed_and_critical_high_metrics_use_current_status_and_severity(self):
        result=metrics([
            {'status':'open','severity':'Critical','priority':True,'verified':False,'is_new':False},
            {'status':'open','severity':'High','priority':True,'verified':False,'is_new':False},
            {'status':'fixed','severity':'Critical','priority':False,'verified':False,'is_new':False},
            {'status':'risk_accepted','severity':'High','priority':False,'verified':False,'is_new':False},
        ])
        self.assertEqual(result['critical_high'], 2)
        self.assertEqual(result['fixed'], 1)

    def test_no_import_is_unknown_not_clean(self):
        self.assertEqual(project_state([]),'no_data')

    def test_uploaded_report_does_not_prove_scanner_coverage(self):
        self.assertEqual(project_state([{'status':'complete','profile':'full','scanners':{'sast','secrets'}}]),'partial')
        self.assertEqual(project_state([{'status':'complete','profile':'full','scanners':{'sast','sca','secrets'}}]),'reported')

    def test_severity_and_scanner_charts_count_open_groups_only(self):
        groups = [
            {'status': 'open', 'severity': 'High', 'scanner': 'sast'},
            {'status': 'open', 'severity': 'High', 'scanner': 'sca'},
            {'status': 'fixed', 'severity': 'Critical', 'scanner': 'secrets'},
        ]

        severity_chart_data = severity_chart(groups)
        severity = {row['key']: row['count'] for row in severity_chart_data['segments']}
        scanner_chart_data = scanner_chart(
            groups, {'sast': 'OpenGrep / SAST', 'sca': 'Trivy / SCA', 'secrets': 'Gitleaks / Secrets'},
        )
        scanners = {row['key']: row['count'] for row in scanner_chart_data['segments']}

        self.assertEqual(severity_chart_data['total'], 2)
        self.assertEqual(severity['High'], 2)
        self.assertEqual(severity['Critical'], 0)
        self.assertEqual(
            next(row for row in severity_chart_data['segments'] if row['key'] == 'High')['dasharray'],
            '100.000 0.000',
        )
        self.assertEqual(scanner_chart_data['total'], 2)
        self.assertEqual(scanners, {'sast': 1, 'sca': 1})
        self.assertTrue(all(
            row['dasharray'] == '50.000 50.000'
            for row in scanner_chart_data['segments']
        ))

    def test_coverage_chart_includes_missing_and_partial_projects(self):
        rows = [{'state': 'reported'}, {'state': 'partial'}, {'state': 'no_data'}]
        labels = {'reported': 'Опубликованы', 'partial': 'Частично', 'fast': 'Быстрый',
                  'unknown': 'Неизвестно', 'no_data': 'Нет данных'}

        chart_data = coverage_chart(rows, labels)
        chart = {row['key']: row['count'] for row in chart_data['segments']}

        self.assertEqual(chart_data['total'], 3)
        self.assertEqual(chart['reported'], 1)
        self.assertEqual(chart['partial'], 1)
        self.assertEqual(chart['no_data'], 1)
        self.assertEqual(chart['unknown'], 0)

    def test_cwe_chart_counts_open_findings_only(self):
        from .dashboard import cwe_chart
        chart = cwe_chart([
            {'status':'open','cwe':79},
            {'status':'open','cwe':79},
            {'status':'open','cwe':89},
            {'status':'fixed','cwe':79},
            {'status':'open','cwe':None},
        ])
        self.assertEqual(chart['total'], 3)
        self.assertEqual([(row['label'], row['count']) for row in chart['segments']],
                         [('CWE-79', 2), ('CWE-89', 1)])

    def test_activity_chart_counts_each_run_once_and_fills_empty_days(self):
        runs = [
            [SimpleNamespace(created=datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)),
             SimpleNamespace(created=datetime(2026, 11, 20, 10, 1, tzinfo=timezone.utc))],
            [SimpleNamespace(created=datetime(2026, 11, 20, 11, 0, tzinfo=timezone.utc))],
            [SimpleNamespace(created=datetime(2026, 11, 19, 10, 0, tzinfo=timezone.utc))],
        ]

        chart = activity_chart(runs, days=3, today=date(2026, 11, 20))

        self.assertEqual([row['count'] for row in chart], [0, 1, 2])
        self.assertEqual([row['percent'] for row in chart], [0, 50, 100])

class CardSignalCountsTests(unittest.TestCase):
    def test_totals_do_not_confuse_history_with_signals(self):
        from .dashboard import card_signal_counts
        self.assertEqual(card_signal_counts([{'signal_count':3,'occurrences':20},{'signal_count':0},{'signal_count':None}]),dict(cards=3,signals=3,unknown=1))
