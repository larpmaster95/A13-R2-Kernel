#!/usr/bin/env python3
"""Apply only the reviewed, exact-source ring buffer subset. No merge fallback."""
import argparse, hashlib, json, os, subprocess
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument('--kernel',type=Path,required=True); p.add_argument('--results',type=Path,required=True); a=p.parse_args()
root=Path(__file__).resolve().parents[1]; kernel=a.kernel.resolve(); result=a.results.resolve(); result.mkdir(parents=True,exist_ok=True)
manifest=json.loads((root/'compatibility/targeted-ringbuf-manifest.json').read_text()); patch=root/'compatibility/targeted-ringbuf.patch'
def digest(f): return hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else None
def check(key):
    mismatches=[name for name,hashes in manifest.items() if digest(kernel/name)!=hashes[key]]
    if mismatches: raise SystemExit(f'STOP: {key} source hash mismatch: {mismatches}')
check('before')
# The kernel is an extracted source tree inside the Actions checkout.
# Prevent Git from discovering the enclosing checkout and skipping all paths.
env = os.environ.copy()
for key in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE',
            'GIT_PREFIX', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES'):
    env.pop(key, None)
env['GIT_CEILING_DIRECTORIES'] = str(kernel.parent)
print(f'Applying patch relative to {kernel} (parent repository discovery disabled)', flush=True)
subprocess.run(['git','apply','--verbose','--check','--whitespace=error',str(patch)],cwd=kernel,env=env,check=True)
subprocess.run(['git','apply','--verbose','--whitespace=error',str(patch)],cwd=kernel,env=env,check=True)
check('after')
(result/'v07-applied.patch').write_bytes(patch.read_bytes())
(result/'v07-import.json').write_text(json.dumps({'status':'restricted_reference_candidate_applied','files':len(manifest),'map_type':27,'implemented_helper_ids':[130,131,132,133],'not_implemented_helper_ids':[134],'boot_ready':False,'note':'Restricted reference model; full compile, runtime verifier tests, donor object validation, loader and framework remain unverified. Never flash this candidate.'},indent=2)+'\n')
print('Restricted ring buffer reference candidate applied; compile-only, not boot ready.')
