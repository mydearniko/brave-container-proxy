"""Import object files from matching Windows jobs, then let Siso validate the build."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import zstandard
from checkpoint_pb2 import Record, State
from shard import COUNT, DEPS_HEADER, REPAIR_COUNT, SKIP_SCRATCH


def records(folder):
    with (folder / '.siso_deps').open('rb') as f:
        if f.read(len(DEPS_HEADER)) != DEPS_HEADER:
            raise ValueError('Wrong dependency log version')
        while raw := f.read(4):
            size, = struct.unpack('<I', raw)
            if not 0 < size <= 4 * 1024 * 1024:
                raise ValueError('Invalid dependency record')
            yield Record.FromString(f.read(size))
            f.read(-size % 4)


def read_state(folder):
    with (folder / '.siso_fs_state').open('rb') as f, zstandard.ZstdDecompressor().stream_reader(f) as reader:
        return State.FromString(reader.read())


def key(path):
    return os.path.normcase(os.path.normpath(path))


def restore_precision(path, entry):
    # 7z stores timestamps in 100 ns units. NTFS already uses this precision.
    stamp = entry.id.mod_time
    if stamp % 100 == 0 or not entry.digest.hash:
        return
    info = path.stat()
    if info.st_mtime_ns == stamp - stamp % 100:
        with path.open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != entry.digest.hash:
                raise ValueError(f'Object content changed: {path}')
        os.utime(path, ns=(info.st_atime_ns, stamp))


def input_stamp(name, expected, entries, files):
    # A worker may have compiled the same header minutes before the baseline
    # generated it. Only use the baseline time when the contents match.
    if not expected:
        return -1
    entry = entries.get(name)
    if entry is not None and entry.digest.hash:
        return entry.id.mod_time if entry.digest.hash == expected else -1
    # Most translation units are only present in their own worker's log.
    if name not in files:
        if not os.path.isfile(name):
            return -1
        with open(name, 'rb') as f:
            files[name] = (hashlib.file_digest(f, 'sha256').hexdigest(), os.fstat(f.fileno()).st_mtime_ns)
    digest, stamp = files[name]
    return stamp if digest == expected else -1


def import_deps(folder, out, paths, wanted, hashes, entries, files):
    # Path IDs are local to each Siso process. Remap both ends of each imported edge.
    names = []
    stamps = []
    imported = set()
    local_ids = []
    with (out / '.siso_deps').open('ab') as log:
        for rec in records(folder):
            for path in rec.paths:
                if path.id != len(names):
                    raise ValueError('Invalid path ID')
                names.append(path.pathname)
                local_ids.append(paths.get(path.pathname))
                stamps.append(None)
            for dep in rec.deps:
                target = names[dep.out_id]
                if target not in wanted:
                    continue
                latest = 0
                for i in dep.input_ids:
                    if stamps[i] is None:
                        name = key(out / names[i])
                        stamps[i] = input_stamp(name, hashes.get(name), entries, files)
                    if stamps[i] < 0:
                        latest = -1
                        break
                    latest = max(latest, stamps[i])
                if latest < 0:
                    continue
                entry = Record()

                def remap(i):
                    if local_ids[i] is None:
                        name = names[i]
                        local_ids[i] = paths[name] = len(paths)
                        entry.paths.add(id=paths[name], pathname=name)
                    return local_ids[i]

                new = entry.deps.add()
                new.CopyFrom(dep)
                new.out_id = remap(dep.out_id)
                obj = wanted[target]
                if latest > obj.id.mod_time and obj.digest.hash:
                    path = folder / target
                    with path.open('rb') as f:
                        if hashlib.file_digest(f, 'sha256').hexdigest() != obj.digest.hash:
                            raise ValueError(f'Object content changed: {path}')
                    os.utime(path, ns=(path.stat().st_atime_ns, latest))
                    obj.id.mod_time = new.out_mtime = latest
                    obj.updated_time = max(obj.updated_time, latest)
                new.input_ids[:] = [remap(i) for i in dep.input_ids]
                data = entry.SerializeToString()
                log.write(struct.pack('<I', len(data)))
                log.write(data)
                log.write(bytes(-len(data) % 4))
                imported.add(target)
    return imported


def extract(archive, directory):
    subprocess.run(['7z', 'x', '-y', SKIP_SCRATCH, '-o' + str(directory), archive], check=True)
    return directory / 'Static'


def merge(parts, output):
    out = extract(parts / 'part-0.7z', output)
    baseline = json.loads((out / 'bc-plan.json').read_text(encoding='utf-8'))
    if baseline['index'] != 0:
        raise ValueError('Missing baseline')
    state = read_state(out)
    entries = {key(e.name): e for e in state.entries}
    files = {}
    paths = {p.pathname: p.id for r in records(out) for p in r.paths}
    targets = set(baseline['objects'])
    for p in targets:
        entry = entries.get(key(out / p))
        if entry is not None:
            restore_precision(out / p, entry)
    total = 0
    for index in range(1, COUNT + REPAIR_COUNT):
        archive = parts / f'part-{index}.7z'
        if not archive.exists():
            if index < COUNT:
                print(f'No shard {index}; its objects will be compiled during final build')
            continue
        with tempfile.TemporaryDirectory(dir=output) as tmp:
            folder = extract(archive, Path(tmp))
            plan = json.loads((folder / 'bc-plan.json').read_text(encoding='utf-8'))
            built = {p for p in plan['objects'] if (folder / p).is_file()}
            if index != plan['index'] or plan['graph'] != baseline['graph'] or not targets.isdisjoint(built):
                raise ValueError(f'Incompatible object graph in shard {index}')
            targets.update(built)
            other = read_state(folder)
            if state.digest_function != other.digest_function:
                raise ValueError('Different Siso digest functions')
            wanted = {p for p in built if not (out / p).exists()}
            by_path = {key(out / p): p for p in wanted}
            candidates = {}
            hashes = {}
            for e in other.entries:
                name = key(e.name)
                if name in by_path and e.cmd_hash:
                    candidates[by_path[name]] = e
                if e.digest.hash:
                    hashes[name] = e.digest.hash
            imported = import_deps(folder, out, paths, candidates, hashes, entries, files)
            for p in imported:
                path = out / p
                path.parent.mkdir(parents=True, exist_ok=True)
                (folder / p).rename(path)
                restore_precision(path, candidates[p])
                entries[key(path)] = candidates[p]
            print(f'Shard {index}: imported {len(imported)} objects, {len(wanted)-len(imported)} for Siso to rebuild', flush=True)
            total += len(imported)
    if not total:
        raise ValueError('None of the distributed objects could be imported')
    # Never carry a no-op marker from an individual shard to the final graph.
    state.ClearField('last_checked')
    state.ClearField('build_targets')
    state.ClearField('entries')
    state.entries.extend(sorted(entries.values(), key=lambda e: e.name))
    tmp = out / '.siso_fs_state.new'
    tmp.write_bytes(zstandard.ZstdCompressor(level=1).compress(state.SerializeToString()))
    tmp.replace(out / '.siso_fs_state')
    print(f'Restored {total} additional objects for validation and linking')


if __name__ == '__main__':
    merge(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
