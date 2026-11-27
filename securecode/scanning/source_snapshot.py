"""Bounded, private source snapshots for stable local CI checkouts (POSIX)."""
import hashlib
import math
import os
from pathlib import Path
import shutil
import stat
import time

from securecode.scanning.language_profiles import PROFILES, language_of


def snapshot(source, destination, reports):
    if source == reports or reports in source.parents:
        raise ValueError('Нельзя сканировать каталог отчётов')
    limits = {}
    for name, default in [('SNAPSHOT_MAX_BYTES', 2 * 1024 ** 3),
                          ('SNAPSHOT_MAX_ENTRIES', 100000), ('SNAPSHOT_TIMEOUT_SECONDS', 120)]:
        try:
            value = (float if name.endswith('SECONDS') else int)(os.environ.get(name, default))
            if value <= 0 or not math.isfinite(value):
                raise ValueError()
        except (ValueError, OverflowError):
            raise ValueError(f'Некорректный {name}: требуется положительное конечное число') from None
        limits[name] = value
    deadline = time.monotonic() + limits['SNAPSHOT_TIMEOUT_SECONDS']
    entries = 0
    total_bytes = 0
    records = []
    counts = {name: 0 for name in PROFILES}
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def check_time():
        # Cooperative deadline: a blocked filesystem syscall needs runner-level timeout.
        if time.monotonic() >= deadline:
            raise ValueError('Превышен SNAPSHOT_TIMEOUT_SECONDS')

    def copy_directory(source_fd, relative, depth):
        nonlocal entries, total_bytes
        if depth > 128:
            raise ValueError('Превышена максимальная глубина снимка (128)')
        check_time()
        # Stream entries instead of materializing an unbounded directory listing.
        with os.scandir(source_fd) as children:
            for entry in children:
                check_time()
                child = relative / entry.name
                if entry.name == '.git' or source / child == reports:
                    continue
                entries += 1
                if entries > limits['SNAPSHOT_MAX_ENTRIES']:
                    raise ValueError('Превышен SNAPSHOT_MAX_ENTRIES')
                mode = entry.stat(follow_symlinks=False).st_mode
                target = destination / child
                if stat.S_ISLNK(mode):
                    continue
                if stat.S_ISDIR(mode):
                    child_fd = os.open(entry.name, directory_flags, dir_fd=source_fd)
                    try:
                        target.mkdir(mode=0o700)
                        copy_directory(child_fd, child, depth + 1)
                    finally:
                        os.close(child_fd)
                    continue
                if not stat.S_ISREG(mode):
                    raise ValueError('Источник содержит неподдерживаемый специальный файл')
                # Never follow a file replaced with a symlink during copying.
                fd = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_fd)
                with os.fdopen(fd, 'rb') as stream:
                    metadata = os.fstat(stream.fileno())
                    if not stat.S_ISREG(metadata.st_mode):
                        raise ValueError('Источник изменился: ожидался обычный файл')
                    if metadata.st_size > limits['SNAPSHOT_MAX_BYTES'] - total_bytes:
                        raise ValueError('Превышен SNAPSHOT_MAX_BYTES')
                    file_digest = hashlib.sha256()
                    with target.open('xb') as output:
                        target.chmod(0o600)
                        while True:
                            check_time()
                            block = stream.read(64 * 1024)
                            if not block:
                                break
                            total_bytes += len(block)
                            if total_bytes > limits['SNAPSHOT_MAX_BYTES']:
                                raise ValueError('Превышен SNAPSHOT_MAX_BYTES')
                            output.write(block)
                            file_digest.update(block)
                records.append((child, file_digest.digest()))
                language = language_of(child.as_posix())
                if language:
                    counts[language] += 1

    # Only remove a destination created by this invocation, never an existing tree.
    root_fd = os.open(source, directory_flags)
    created = False
    try:
        destination.mkdir(mode=0o700)
        created = True
        copy_directory(root_fd, Path(), 0)
        if not records or not any(counts.values()):
            raise ValueError('В проекте нет поддерживаемых файлов Java/Python/JavaScript/TypeScript')
        digest = hashlib.sha256()
        for relative, file_hash in sorted(records):
            check_time()
            digest.update(relative.as_posix().encode() + b'\0')
            digest.update(file_hash)
        check_time()
        return dict(sha256=digest.hexdigest(), files=len(records),
                    java_files=sum(path.suffix == '.java' for path, _ in records),
                    language_files=counts, bytes=total_bytes, entries=entries,
                    limits=limits, symlink_policy='excluded', git_history='excluded')
    except BaseException:
        if created:
            shutil.rmtree(destination, ignore_errors=True)
        raise
    finally:
        os.close(root_fd)
