import unittest
from .finding_sections import section, ordered_findings


class FindingSectionTests(unittest.TestCase):
    def test_unreviewed_first_confirmed_next_resolved_last(self):
        rows=[dict(status='false_positive',verified=False,id=1,severity='High'),
              dict(status='open',verified=True,id=2,severity='Critical'),
              dict(status='open',verified=False,id=3,severity='Medium')]
        self.assertEqual([r['id'] for r in ordered_findings(rows)],[3,2,1])

    def test_expired_risk_requires_review_even_if_verified(self):
        self.assertEqual(section(dict(status='under_review',verified=True)),0)
        self.assertEqual(section(dict(status='risk_accepted',verified=True)),2)

    def test_priority_within_section_and_global_sort_before_pagination(self):
        rows=[dict(status='fixed',id=i,severity='Critical') for i in range(60)]
        rows.append(dict(status='open',verified=False,id=100,severity='High'))
        self.assertEqual(ordered_findings(rows)[:50][0]['id'],100)

    def test_selected_sort_orders_within_review_sections(self):
        rows=[
            dict(status='open',verified=False,id=1,severity='Medium',name='Zulu',rule='R2',
                 status_label='Open',finding=type('Finding',(),{'file_path':'z.py'})()),
            dict(status='open',verified=False,id=2,severity='High',name='Alpha',rule='R1',
                 status_label='Open',finding=type('Finding',(),{'file_path':'a.py'})()),
            dict(status='fixed',verified=False,id=3,severity='Critical',name='Aardvark',rule='R0',
                 status_label='Fixed',finding=type('Finding',(),{'file_path':'0.py'})()),
        ]
        self.assertEqual([row['id'] for row in ordered_findings(rows, 'title')], [2, 1, 3])
        self.assertEqual([row['id'] for row in ordered_findings(rows, 'file')], [2, 1, 3])
        self.assertEqual([row['id'] for row in ordered_findings(rows, 'invalid')], [2, 1, 3])
