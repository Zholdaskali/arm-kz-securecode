"""Download checksum-pinned OpenGrep and build an offline, static Docker image."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from securecode.scanning.sast_engine import ROOT, lock_data

def verify_binary(path, digest):
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise ValueError('OpenGrep SHA-256 mismatch or unsafe binary path')
    return path

def install():
    lock=lock_data()
    arch=subprocess.check_output(['docker','info','--format','{{.Architecture}}'],text=True,timeout=30).strip()
    arch={'aarch64':'arm64','x86_64':'amd64'}.get(arch,arch)
    if arch not in lock['assets']:raise ValueError('Unsupported Docker architecture: '+arch)
    asset=lock['assets'][arch]
    cache=ROOT/'reports/tool-cache/opengrep';cache.mkdir(parents=True,exist_ok=True)
    binary=cache/asset['name']
    if not binary.exists() and not binary.is_symlink():
        with tempfile.NamedTemporaryFile(dir=cache,delete=False) as output:
            temp=Path(output.name)
            try:
                url=f"https://github.com/opengrep/opengrep/releases/download/v{lock['version']}/{asset['name']}"
                with urllib.request.urlopen(url,timeout=120) as response:shutil.copyfileobj(response,output)
                output.flush();verify_binary(temp,asset['sha256']);temp.replace(binary)
            finally:temp.unlink(missing_ok=True)
    verify_binary(binary,asset['sha256'])
    # Never send the source repository, reports, or credentials as build context.
    with tempfile.TemporaryDirectory(prefix='securecode-opengrep-') as directory:
        context=Path(directory);shutil.copyfile(binary,context/'opengrep')
        shutil.copyfile(ROOT/'docker/opengrep.Dockerfile',context/'Dockerfile')
        subprocess.run(['docker','build','--network','none','--build-arg',
            'BINARY_SHA256='+asset['sha256'],'-t',lock['image'],str(context)],check=True,timeout=180)
    version=subprocess.check_output(['docker','run','--rm','--network','none','--read-only',
        '--cap-drop','ALL',lock['image'],'--version'],text=True,timeout=30).strip()
    if version!=lock['version']:raise ValueError('Built OpenGrep version mismatch')
    image_id=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',lock['image']],text=True,timeout=30).strip()
    print('OpenGrep готов:',version,arch,image_id)

if __name__=='__main__':
    try:install()
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        print('OpenGrep не установлен: '+str(error),file=sys.stderr);sys.exit(2)
