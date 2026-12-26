"""Preserve unchanged Ninja input timestamps across fresh Windows checkouts."""

import hashlib
import json
import os
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from itertools import batched
from pathlib import Path


def files(root, directory):
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name in ('.git', '.cipd') or (directory == root and entry.name == 'out'):
                continue
            if entry.is_symlink() or entry.is_junction():
                continue
            if entry.is_dir():
                yield from files(root, entry.path)
            elif entry.is_file():
                yield entry


def record(root, entry, previous):
    name = entry.path[len(root) + 1:]
    info = entry.stat()
    with open(entry.path, 'rb') as src:
        digest = hashlib.file_digest(src, 'sha256').hexdigest()
    stamp = info.st_mtime_ns
    old = previous.get(name)
    unchanged = old is not None and old[0] == digest
    if unchanged and old[1] != stamp:
        writable = info.st_mode & stat.S_IWRITE
        if not writable:
            os.chmod(entry.path, stat.S_IWRITE)
        try:
            os.utime(entry.path, ns=(info.st_atime_ns, old[1]))
            stamp = old[1]
        finally:
            if not writable:
                os.chmod(entry.path, info.st_mode)
    return json.dumps([name, digest, stamp]) + '\n', unchanged


def main(root, manifest):
    previous = {}
    if manifest.exists():
        with manifest.open(encoding='ascii') as src:
            for name, digest, stamp in map(json.loads, src):
                previous[name] = (digest, stamp)
    tmp = manifest.with_suffix('.tmp')
    total = matched = 0
    with ThreadPoolExecutor(max_workers=8) as pool, tmp.open('w', encoding='ascii') as out:
        for batch in batched(files(root, root), 2048):
            for line, unchanged in pool.map(lambda e: record(root, e, previous), batch):
                out.write(line)
                total += 1
                matched += unchanged
            if total % 102400 == 0:
                print(f'Indexed {total} source files ({matched} unchanged)', flush=True)
    tmp.replace(manifest)
    print(f'Indexed {total} source files ({matched} unchanged, {total - matched} new or changed)')


if __name__ == '__main__':
    main(os.path.abspath(sys.argv[1]), Path(sys.argv[2]))
