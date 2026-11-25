import hashlib
import importlib
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))

class CommunityPatchTests(unittest.TestCase):
    def test_gcm_exclusion_is_only_adjacent_explicit_decryption(self):
        m=self.module()
        source=b'rules:\n- id: gcm-detection\n  patterns:\n  - pattern-either:\n    - pattern: new GCMParameterSpec(...);\n  severity: INFO\n'
        result=m.patched_gcm_decrypt(source)
        self.assertIn(b'Cipher.DECRYPT_MODE',result)
        self.assertNotIn(b'ENCRYPT_MODE',result)
        self.assertIn(b'pattern: new GCMParameterSpec(...);',result)
        with self.assertRaises(ValueError):m.patched_gcm_decrypt(result)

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

    def test_spring_allowlist_patch_preserves_upstream_and_rejects_ambiguous_structure(self):
        m=self.module()
        source=b"rules:\n- id: spring-sqli\n  pattern-sanitizers:\n  - pattern: original\n"
        patched=m.patched_spring_allowlist(source)
        self.assertIn(b'pattern: original',patched)
        self.assertIn(b'$PREFIX + $VALUE + $SUFFIX',patched)
        self.assertIn(b'public $RETURN $NAME(..., String $VALUE, ...)',patched)
        self.assertIn(b'constant-propagation: false',patched)
        with self.assertRaises(ValueError): m.patched_spring_allowlist(b'unknown')

    def test_jdbc_amendment_keeps_sink_patterns_and_rejects_ambiguous_input(self):
        m=self.module()
        source=b"rules:\n- id: jdbc-sqli\n  patterns:\n  - pattern: sentinel($SQL)\n  metadata:\n    category: security\n"
        patched=m.patched_jdbc_map(source)
        self.assertIn(b'pattern: sentinel($SQL)',patched)
        self.assertIn(b'focus-metavariable: $QUERY',patched)
        self.assertIn(b'$KEY != $BADKEY and $KEY != $OTHERKEY',patched)
        self.assertIn(b'category: security',patched)
        with self.assertRaises(ValueError): m.patched_jdbc_map(source+source)

    def test_jdbc_resources_amendment_is_additive_and_rejects_unknown_structure(self):
        m=self.module()
        source=b"rules:\n- id: jdbc-sqli\n  - pattern-not: |\n      $S.$METHOD(\"...\" + \"...\",...);\n"
        patched=m.patched_jdbc_resources(source)
        self.assertIn(b'try (java.sql.Statement $S = ...)',patched)
        self.assertIn(source.split(b'  - pattern-not:')[1],patched)
        self.assertNotIn(b'mode: taint',patched)
        with self.assertRaises(ValueError):m.patched_jdbc_resources(source+source)

    def test_jdbc_prepared_amendment_keeps_previous_resource_patterns(self):
        m=self.module()
        source=b'rules:\n- id: jdbc-sqli\n  message: >-\n    review\n  languages: [java]\n  patterns:\n  - pattern: sentinel($SQL)\n  - pattern-not: |\n      $S.$METHOD("..." + "...",...);\n  metadata:\n    category: security\n'
        result=m.patched_jdbc_prepared(source)
        self.assertIn(b'prepareStatement',result)
        self.assertIn(b'pattern: sentinel($SQL)',result)
        self.assertIn(b'try (java.sql.Statement $S = ...)',result)
        self.assertNotIn(b'mode: taint',result)
        with self.assertRaises(ValueError):m.patched_jdbc_prepared(source+source)

    def test_jdbc_variable_amendment_preserves_prepared_and_resource_checks(self):
        m=self.module()
        source=b'rules:\n- id: jdbc-sqli\n  message: >-\n    review\n  languages: [java]\n  patterns:\n  - pattern: sentinel($SQL)\n  - pattern-not: |\n      $S.$METHOD("..." + "...",...);\n  metadata:\n    category: security\n'
        result=m.patched_jdbc_variable(source)
        self.assertIn(b'pattern: sentinel($SQL)',result)
        self.assertIn(b'try (java.sql.Statement $S = ...)',result)
        self.assertIn(b'private $PRIVATE_RETURN',result)
        self.assertIn(b'constant-propagation: false',result)
        self.assertNotIn(b'mode: taint',result)
        with self.assertRaises(ValueError):m.patched_jdbc_variable(source+source)
