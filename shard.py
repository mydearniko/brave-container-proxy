"""Compile disjoint slices of the actual Brave Ninja graph with normal Siso rules."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

COUNT = 18
ROOT = 'brave:create_dist_zips'
DEPS_HEADER = b'# siso_deps\n\x01\0\0\0'
# The wasm build exposes wasm-bindgen.exe and wasm-opt.exe, not Cargo's
# transient cxxbridge symlinks, whose parent traversal 7-Zip rejects.
SKIP_SCRATCH = '-x!' + str(Path('Static/gen/brave/tools/crates/wasm_crates/release/build/scratch'))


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
    # Snapshot and code-cache generators link most of Chromium. Their few
    # downstream objects must wait for the link job instead of blocking every VM.
    late = {'v8_context_snapshot_generator.exe', 'code_cache_generator.exe', 'mksnapshot.exe'}
    # Group browser objects that require the same certificate generation tools.
    # Shard zero keeps their generated files for the final build.
    browser = {'root_store_tool.exe', 'signer_set_tool.exe', 'transport_security_state_generator.exe'}
    seen = set()

    def visit(path):
        if path in seen or path not in graph:
            return
        seen.add(path)
        for dep in graph[path]:
            visit(dep)
            if dep in late:
                late.add(path)
            if dep in browser:
                browser.add(path)

    visit(ROOT)
    objects = sorted(p for p in seen if p.endswith('.obj'))
    heavy = [p for p in objects if p in browser and p not in late]
    other = [p for p in objects if p not in browser and p not in late]
    print(f'{len(objects)} objects: {len(heavy)} browser, {len(other)} independent, '
          f'{len(objects)-len(heavy)-len(other)} deferred to link', flush=True)
    # Balance the remaining work while avoiding a second compilation of every
    # browser prerequisite on the independent workers.
    groups = 7 if heavy else 0
    chunks = [heavy[i::groups] for i in range(groups)]
    chunks.extend(other[i::COUNT-groups] for i in range(COUNT-groups))
    return objects, chunks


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


REPAIR_COUNT = 8


def remaining(folder, chunks, fingerprint):
    missing = []
    for path in folder.glob('*/Static/bc-plan.json'):
        previous = json.loads(path.read_text(encoding='utf-8'))
        if previous['graph'] != fingerprint or previous['objects'] != chunks[previous['index']]:
            raise ValueError('Interrupted workers used a different object plan')
        missing.extend(p for p in previous['objects'] if not (path.parent / p).is_file())
    return sorted(missing)


def generate(out, index):
    objects, chunks = plan(query(out))
    if len(objects) < COUNT:
        raise ValueError('Not enough objects in release graph')
    fingerprint = hashlib.sha256('\n'.join(objects).encode()).hexdigest()
    if index < COUNT:
        selected = chunks[index]
    else:
        missing = remaining(Path(os.environ['PARTIAL_OBJECTS']), chunks, fingerprint)
        selected = missing[index - COUNT::REPAIR_COUNT]
        if not selected:
            raise ValueError('No missing objects for this repair worker')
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
    subprocess.run(['7z', 'a', '-t7z', '-mx=1', '-mmt=4', '-snl', '-scsUTF-8', SKIP_SCRATCH, archive,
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
