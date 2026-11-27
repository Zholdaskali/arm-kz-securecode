"""Actual SAST engine identity; legacy artifact names are a compatibility contract."""
from securecode.shared.paths import repository_root
import json
from pathlib import Path
ROOT = repository_root()

def lock_data():
    return json.loads((ROOT/'config/opengrep.lock.json').read_text())

def descriptor():
    lock=lock_data()
    return dict(name='opengrep',version=lock['version'],mode='intrafile',
                binary_sha256={arch:asset['sha256'] for arch,asset in lock['assets'].items()},
                jobs=2,max_memory_mib=1024,timeout_seconds=5,interfile=False)

def check_report(data):
    if not isinstance(data,dict) or data.get('version') != lock_data()['version']:
        raise ValueError('SAST report does not match pinned OpenGrep version')

def public_identity(value):
    """Only bounded identity fields may leave private manifests."""
    import re
    if value is None:return None
    if not isinstance(value,dict):raise ValueError('Invalid SAST identity')
    result={key:value.get(key) for key in ('name','version','mode')}
    if result['name'] not in ('opengrep','semgrep') or result['mode'] not in ('intrafile','interfile','intraprocedural'):
        raise ValueError('Invalid SAST identity')
    if not isinstance(result['version'],str) or not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}',result['version']):
        raise ValueError('Invalid SAST version')
    return result
