import hashlib
import importlib
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))

class CommunityPatchTests(unittest.TestCase):
    def module(self):
        self.assertTrue((Path(__file__).resolve().parents[1]/'scripts/community_patches.py').exists(),'Missing verified upstream patch support')
        return importlib.import_module('community_patches')

    def test_corrupt_upstream_is_rejected_without_modifying_it(self):
        m=self.module()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/m.JWT_PATH;p.parent.mkdir(parents=True);p.write_bytes(b'changed upstream')
            lock={'files':{m.JWT_PATH:'b'*64},'patches':[{'id':'jwt-local-hmac256-overwrite-v1','path':m.JWT_PATH,'upstream_sha256':'a'*64}]}
            with self.assertRaises(ValueError):m.apply_patches(root,lock)
            self.assertEqual(p.read_bytes(),b'changed upstream')

    def test_upstream_hashes_are_separate_and_original_lock_is_unchanged(self):
        m=self.module()
        lock={'files':{m.JWT_PATH:'b'*64},'patches':[{'id':'jwt-local-hmac256-overwrite-v1','path':m.JWT_PATH,'upstream_sha256':'a'*64}]}
        self.assertEqual(m.upstream_files(lock),{m.JWT_PATH:'a'*64})
        self.assertEqual(lock['files'][m.JWT_PATH],'b'*64)

    def test_unknown_patch_and_path_traversal_are_rejected(self):
        m=self.module()
        for id,path in [('unknown',m.JWT_PATH),('jwt-local-hmac256-overwrite-v1','../outside.yaml')]:
            lock={'files':{path:'b'*64},'patches':[{'id':id,'path':path,'upstream_sha256':'a'*64}]}
            with self.assertRaises(ValueError):m.upstream_files(lock)

    def test_two_distinct_reviewed_patches_keep_separate_upstream_hashes(self):
        m=self.module()
        sql='java/lang/security/audit/sqli/tainted-sql-from-http-request.yaml'
        lock={'files':{m.JWT_PATH:'b'*64,sql:'d'*64},'patches':[
            {'id':'jwt-local-hmac256-overwrite-v1','path':m.JWT_PATH,'upstream_sha256':'a'*64},
            {'id':'sql-bounded-constant-ternary-v1','path':sql,'upstream_sha256':'c'*64}]}
        self.assertEqual(m.upstream_files(lock),{m.JWT_PATH:'a'*64,sql:'c'*64})

    def test_duplicate_patch_is_rejected(self):
        m=self.module()
        entry={'id':'jwt-local-hmac256-overwrite-v1','path':m.JWT_PATH,'upstream_sha256':'a'*64}
        with self.assertRaises(ValueError):
            m.upstream_files({'files':{m.JWT_PATH:'b'*64},'patches':[entry,entry]})
