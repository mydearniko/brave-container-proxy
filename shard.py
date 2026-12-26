"""Compile disjoint slices of the actual Brave Ninja graph with normal Siso rules."""

import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys

COUNT = 18
ROOT = 'brave:create_dist_zips'
DEPS_HEADER = b'# siso_deps\n\x01\0\0\0'


def plan(lines):
    graph = {}
    for line in lines:
        row = json.loads(line)
        deps = tuple(p for key in ('inputs', 'implicit_inputs', 'order_only_inputs', 'validation_inputs')
                     for p in row.get(key, ()))
        graph[row['output']] = deps
        for key in ('extra_outputs', 'implicit_outputs'):
            for path in row.get(key, ()):
                graph[path] = (row['output'],)
    if ROOT not in graph:
        raise ValueError(f'Missing {ROOT} in Ninja graph')
    seen = set()
    stack = [ROOT]
    while stack:
        target = stack.pop()
        if target in seen or target not in graph:
            continue
        seen.add(target)
        stack.extend(graph[target])
    # Spread adjacent files within large libraries (Blink, V8, Chrome) over all jobs.
    objects = sorted(p for p in seen if p.endswith('.obj'))
    print(f'{len(seen)} reachable outputs, {len(objects)} object files', flush=True)
    return objects


def query(out):
    src = out.parents[1]
    siso = next((src / 'third_party/siso').rglob('siso.exe'))
    with subprocess.Popen([siso, 'query', 'graph', '-C', out], cwd=src, stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            yield line
        if proc.wait():
            raise RuntimeError('Siso graph query failed')


def export_graph(out, dest):
    # Keep only paths and rule names, never compiler command lines or environment.
    dest.mkdir(parents=True, exist_ok=True)
    with gzip.open(dest / 'graph.jsonl.gz', 'wt', encoding='utf-8', compresslevel=1) as f:
        for line in query(out):
            row = json.loads(line)
            f.write(json.dumps({k: v for k, v in row.items() if k in ('output', 'rule')
                                or k.endswith(('outputs', 'inputs'))}) + '\n')


def generate(out, index):
    objects = plan(query(out))
    if len(objects) < COUNT:
        raise ValueError('Not enough objects in release graph')
    selected = objects[index::COUNT]
    fingerprint = hashlib.sha256('\n'.join(objects).encode()).hexdigest()
    print(f'Shard {index}: {len(selected)} objects, graph {fingerprint}', flush=True)
    (out / 'bc-plan.json').write_text(json.dumps({'index': index, 'graph': fingerprint,
                                                  'objects': selected}), encoding='utf-8')
    with (out / 'bc-shard.ninja').open('w', encoding='utf-8', newline='\n') as f:
        f.write('subninja build.ninja\nbuild bc_shard: phony')
        for path in selected:
            f.write(' $\n  ' + path.replace('$', '$$').replace(' ', '$ ').replace(':', '$:'))
        f.write('\n')


def save(out, index, dest):
    manifest = json.loads((out / 'bc-plan.json').read_text(encoding='utf-8'))
    if index != manifest['index']:
        raise ValueError('Wrong shard')
    with (out / '.siso_deps').open('rb') as f:
        if f.read(len(DEPS_HEADER)) != DEPS_HEADER:
            raise ValueError('Unexpected Siso dependency log format')
    built = [p for p in manifest['objects'] if (out / p).is_file()]
    print(f'Saving {len(built)}/{len(manifest["objects"])} objects from shard {index}')
    if not built:
        raise ValueError('No compiled objects')
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest / f'part-{index}.7z'
    if index == 0:
        # One workspace provides all shared tools, generated headers and the source manifest.
        paths = ['Static']
    else:
        paths = ['Static/' + p for p in [*built, '.siso_deps', '.siso_fs_state', 'bc-plan.json']]
    filelist = out.parent / 'archive-list.txt'
    filelist.write_text('\n'.join(paths), encoding='utf-8')
    subprocess.run(['7z', 'a', '-t7z', '-mx=1', '-mmt=4', '-snl', '-scsUTF-8', archive,
                    '@' + str(filelist)], cwd=out.parent, check=True)


if __name__ == '__main__':
    cmd, folder, *args = sys.argv[1:]
    out = Path(folder).resolve()
    if cmd == 'init':
        # Select the versioned protobuf log instead of the legacy Ninja format.
        with (out / '.siso_deps').open('xb') as f:
            f.write(DEPS_HEADER)
    elif cmd == 'graph':
        export_graph(out, Path(args[0]))
    elif cmd == 'plan':
        generate(out, int(args[0]))
    elif cmd == 'save':
        save(out, int(args[0]), Path(args[1]).resolve())
    else:
        raise ValueError(cmd)
