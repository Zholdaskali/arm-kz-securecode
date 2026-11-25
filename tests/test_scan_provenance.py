import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from scan_provenance import describe


class ProvenanceTests(unittest.TestCase):
    def test_metadata_has_clear_identity_and_only_safe_urls(self):
        manifest = {'git': {'commit': 'a' * 40, 'author': 'Анна', 'subject': 'Fix access'},
                    'profile': 'full', 'status': 'complete', 'run_id': 'one',
                    'ci': {'pipeline_url': 'https://git.example/team/app/-/pipelines/20',
                           'actor': 'anna', 'job_url': 'javascript:alert(1)'}}
        result = describe(manifest)
        self.assertEqual(result['author'], 'Анна')
        self.assertEqual(result['subject'], 'Fix access')
        self.assertEqual(result['actor'], 'anna')
        self.assertNotIn('job_url', result)
        self.assertEqual(result['scan_status'], 'complete')

    def test_missing_metadata_does_not_invent_author_or_pipeline(self):
        result = describe({'git': {'commit': 'a' * 40}})
        self.assertEqual(result.get('author', ''), '')
        self.assertNotIn('pipeline_url', result)

    def test_credential_urls_are_not_persisted(self):
        self.assertNotIn('pipeline_url', describe({'ci': {'pipeline_url': 'https://token:secret@example/a'}}))

    def test_secret_identity_requires_one_snapshot_and_scanner_policy(self):
        manifest={'sast_observations':[{'source_guard':'a'*64}], 'images':{'gitleaks':'image@sha256:one'}}
        result=describe(manifest)
        self.assertEqual(result['secret_source_guard'],'a'*64)
        changed=describe(dict(manifest,images={'gitleaks':'image@sha256:two'}))
        self.assertNotEqual(result['secret_policy'],changed['secret_policy'])
        self.assertNotIn('secret_source_guard',describe({'sast_observations':[{'source_guard':'a'*64}]}))
        self.assertNotIn('secret_source_guard',describe(dict(manifest,sast_observations=[{'source_guard':'a'*64},{'source_guard':'b'*64}])))

    def test_secret_identity_does_not_require_a_sast_finding(self):
        result=describe({'secret_source_guard':'b'*64,'sast_observations':[], 'images':{'gitleaks':'image@sha256:one'}})
        self.assertEqual(result.get('secret_source_guard'),'b'*64)

    def test_merge_title_is_extracted_without_exporting_full_body(self):
        from scan_provenance import merge_title
        message="Merge branch 'demo/fix' into 'main'\n\nFix command runner\n\nSee merge request root/demo!4\n"
        self.assertEqual(merge_title(message),{'change_title':'Fix command runner','merge_request_iid':'4'})
        result=describe({'git':dict(subject=message.splitlines()[0],**merge_title(message))})
        self.assertEqual(result['change_title'],'Fix command runner')
        self.assertNotIn('See merge request',str(result))

    def test_ordinary_or_incomplete_commit_body_does_not_invent_mr(self):
        from scan_provenance import merge_title
        self.assertEqual(merge_title('Normal commit\n\nPrivate details'),{})
        self.assertEqual(merge_title("Merge branch 'a' into 'main'\n\nNo MR footer"),{})
