"""Optional, build-free SpotBugs + FindSecBugs over trusted CI artifacts."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile

JDK = 'eclipse-temurin:21-jdk@sha256:0a3f329821dcadf54b2a3033a15e2e9f007069a9db43d7f51897e6b80e726b07'
TOOL_SHA256 = 'ff546e16e596ade5b6534a6da87881e569429bf46dfd8faed63ca63cdd69b4f8'
MAX_BYTES = 2 * 1024 ** 3
MAX_FILES = 100000


def require(condition):
    if not condition:
        raise ValueError('invalid or incomplete bytecode evidence')


def regular_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        raw = stream.read(limit + 1)
        require(len(raw) <= limit)
        return raw


def relative(value):
    require(isinstance(value, str) and 0 < len(value) < 4096)
    path = PurePosixPath(value)
    require(not path.is_absolute() and '..' not in path.parts and '\\' not in value and ':' not in value)
    require(all(ord(c) >= 32 for c in value) and str(path) != '.')
    return path


def prepare_artifacts(root, output, commit):
    require(not root.is_symlink() and root.is_dir())
    root = root.resolve()
    manifest_raw = regular_bytes(root / 'manifest.json', 1024 * 1024)
    manifest = json.loads(manifest_raw)
    require(isinstance(commit, str) and re.fullmatch('[0-9a-f]{40}', commit))
    require(manifest.get('source_commit') == commit)
    directories, dependencies = manifest.get('class_directories'), manifest.get('dependencies')
    require(isinstance(directories, list) and directories and isinstance(dependencies, list))
    require(len(directories) + len(dependencies) <= 10000)
    paths = set()
    deadline = time.monotonic() + 120

    def checked(value):
        rel = relative(value)
        current = root
        for part in rel.parts:
            current = current / part
            require(not current.is_symlink())
        require(current.exists())
        return current

    entries = 0
    for value in directories:
        directory = checked(value)
        require(directory.is_dir() and output.resolve() != directory and directory not in output.resolve().parents)
        found = 0
        for parent, dirs, files in os.walk(directory, followlinks=False):
            for name in dirs + files:
                entries += 1
                require(entries <= MAX_FILES and time.monotonic() <= deadline)
                candidate = Path(parent) / name
                require(not candidate.is_symlink())
            for name in files:
                path = Path(parent) / name
                require(path.is_file())
                if path.suffix != '.class':
                    continue
                paths.add(path)
                found += 1
        require(found > 0)
    for value in dependencies:
        path = checked(value)
        require(path.suffix == '.jar' and path.is_file())
        paths.add(path)
    output.mkdir(parents=True, exist_ok=False)
    total, hashes, class_count = 0, {}, 0
    for path in sorted(paths):
        require(time.monotonic() <= deadline)
        # Check parents again; never expose caller directories directly to Docker.
        checked(path.relative_to(root).as_posix())
        raw = regular_bytes(path, min(MAX_BYTES - total, 256 * 1024 ** 2))
        total += len(raw)
        require(total <= MAX_BYTES)
        if path.suffix == '.class':
            require(raw.startswith(b'\xca\xfe\xba\xbe'))
            class_count += 1
        rel = path.relative_to(root).as_posix()
        target = output / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        hashes[rel] = hashlib.sha256(raw).hexdigest()
    require(class_count > 0)
    return dict(source_commit=commit, class_count=class_count, class_directories=directories,
        dependencies=dependencies, files_sha256=hashes,
        manifest_sha256=hashlib.sha256(manifest_raw).hexdigest())


def parse_report(raw, expected_classes):
    require(len(raw) <= 32 * 1024 ** 2 and b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper())
    try:
        root = ET.fromstring(raw)
        errors, summary = root.find('Errors'), root.find('FindBugsSummary')
        require(root.tag == 'BugCollection' and errors is not None and summary is not None)
        require(errors.get('errors') == '0' and errors.get('missingClasses') == '0')
        require(not list(errors) and int(summary.get('total_classes', '0')) == expected_classes and expected_classes > 0)
        findings = []
        for bug in root.findall('BugInstance'):
            rule, priority = bug.get('type'), int(bug.get('priority', '0'))
            require(isinstance(rule, str) and re.fullmatch('[A-Z0-9_]+', rule) and priority in (1, 2, 3))
            source = bug.find("SourceLine[@primary='true']")
            if source is None:
                source = bug.find('.//SourceLine')
            cls, method = bug.find('Class'), bug.find('Method')
            path = str(relative(source.get('sourcepath'))) if source is not None and source.get('sourcepath') else None
            line = int(source.get('start', '0')) if source is not None else 0
            findings.append(dict(rule_id=rule, priority=priority,
                **{'class': cls.get('classname') if cls is not None else None},
                method=method.get('name') if method is not None else None,
                path=path, line=line if line > 0 else None))
        return dict(schema_version=1, classes_analyzed=expected_classes, findings=findings)
    except (ET.ParseError, TypeError, AttributeError) as error:
        raise ValueError('invalid bytecode XML') from error


def run_bytecode(folder, commit, artifacts, tool_zip, timeout=600):
    started = time.monotonic()
    state = dict(status='technical_error', reason='invalid_artifacts_or_analysis', findings=None,
                 image=JDK, spotbugs_version='4.9.3', findsecbugs_version='1.14.0', tool_sha256=TOOL_SHA256)
    container = 'securecode-bytecode-' + uuid.uuid4().hex
    invoked = False
    try:
        with tempfile.TemporaryDirectory(prefix='bytecode-', dir=folder) as temporary:
            temporary = Path(temporary)
            info = prepare_artifacts(artifacts, temporary / 'input', commit)
            state['artifacts'] = info
            archive_raw = regular_bytes(tool_zip, 128 * 1024 ** 2)
            require(hashlib.sha256(archive_raw).hexdigest() == TOOL_SHA256)
            # Extract only the verified upstream distribution, never application archives.
            import io
            with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
                require(sum(e.file_size for e in archive.infolist()) <= 512 * 1024 ** 2)
                for entry in archive.infolist():
                    relative(entry.filename.rstrip('/'))
                    require((entry.external_attr >> 16) & 0o170000 != 0o120000)
                archive.extractall(temporary / 'tools')
            output = temporary / 'output'
            output.mkdir()
            command = ['docker', 'run', '--rm', '--name', container, '--network', 'none', '--read-only',
                '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '2g', '--cpus', '2',
                '--pids-limit', '256', '--tmpfs', '/tmp:rw,nosuid,nodev,size=512m',
                '--user', f'{os.getuid()}:{os.getgid()}', '-v', f'{temporary / "input"}:/input:ro',
                '-v', f'{temporary / "tools"}:/tools:ro', '-v', f'{output}:/out', '--entrypoint', 'java', JDK,
                '-Xmx1024m', '-cp', '/tools/lib/*', 'edu.umd.cs.findbugs.LaunchAppropriateUI',
                '-textui', '-effort:max', '-low', '-xml:withMessages',
                '-pluginList', '/tools/lib/findsecbugs-plugin-1.14.0.jar', '-include', '/tools/include.xml',
                '-output', '/out/findsecbugs.xml']
            if info['dependencies']:
                command += ['-auxclasspath', ':'.join('/input/' + p for p in info['dependencies'])]
            command += ['/input/' + p for p in info['class_directories']]
            invoked = True
            result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
            state['exit_code'] = result.returncode
            require(result.returncode == 0)
            raw = regular_bytes(output / 'findsecbugs.xml', 32 * 1024 ** 2)
            data = parse_report(raw, info['class_count'])
            (folder / 'findsecbugs.xml').write_bytes(raw)
            data['xml_sha256'] = hashlib.sha256(raw).hexdigest()
            (folder / 'findsecbugs.json').write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
            state.update(status='complete', reason=None, findings=len(data['findings']),
                         report_sha256=hashlib.sha256((folder / 'findsecbugs.json').read_bytes()).hexdigest())
    except subprocess.TimeoutExpired:
        state['reason'] = 'timeout'
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
        pass
    finally:
        if invoked:
            try:
                subprocess.run(['docker', 'rm', '-f', container], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30)
                # --rm may already have removed the container; nonzero is normal then.
            except (OSError, subprocess.TimeoutExpired):
                state.update(status='technical_error', reason='container_cleanup_failed')
        state['seconds'] = round(time.monotonic() - started, 3)
        (folder / 'findsecbugs-status.json').write_text(json.dumps(state, indent=2) + '\n')
    return state


def load_findings(folder, state):
    require(state.get('status') == 'complete')
    raw = regular_bytes(folder / 'findsecbugs.json', 32 * 1024 ** 2)
    require(hashlib.sha256(raw).hexdigest() == state.get('report_sha256'))
    data = json.loads(raw)
    require(data.get('schema_version') == 1 and data.get('classes_analyzed') == state['artifacts']['class_count'])
    rows = data.get('findings')
    require(isinstance(rows, list) and len(rows) == state['findings'])
    for row in rows:
        require(type(row.get('priority')) is int and row['priority'] in (1, 2, 3))
        require(isinstance(row.get('rule_id'), str) and re.fullmatch('[A-Z0-9_]+', row['rule_id']))
        if row.get('path') is not None:
            relative(row['path'])
        require(row.get('line') is None or type(row['line']) is int and row['line'] > 0)
    return rows
