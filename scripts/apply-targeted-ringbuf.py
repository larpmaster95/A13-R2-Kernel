#!/usr/bin/env python3
"""Apply only the reviewed, exact-source ring buffer subset. No merge fallback."""
import argparse, hashlib, json, subprocess
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument('--kernel',type=Path,required=True); p.add_argument('--results',type=Path,required=True); a=p.parse_args()
root=Path(__file__).resolve().parents[1]; kernel=a.kernel.resolve(); result=a.results.resolve(); result.mkdir(parents=True,exist_ok=True)
manifest=json.loads((root/'compatibility/targeted-ringbuf-manifest.json').read_text()); patch=root/'compatibility/targeted-ringbuf.patch'
def digest(f): return hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else None
def check(key):
    mismatches=[name for name,hashes in manifest.items() if digest(kernel/name)!=hashes[key]]
    if mismatches: raise SystemExit(f'STOP: {key} source hash mismatch: {mismatches}')
check('before')
subprocess.run(['git','apply','--check','--whitespace=error',str(patch)],cwd=kernel,check=True)
subprocess.run(['git','apply','--whitespace=error',str(patch)],cwd=kernel,check=True)
check('after')
(result/'v07-applied.patch').write_bytes(patch.read_bytes())
(result/'v07-import.json').write_text(json.dumps({'status':'targeted_output_only_source_applied','files':len(manifest),'map_type':27,'implemented_helper_ids':[130],'not_implemented_helper_ids':[131,132,133,134],'boot_ready':False,'note':'No reserve/submit verifier support or Android 15 loader integration. Compile-only candidate.'},indent=2)+'\n')
print('Targeted ring buffer source patch applied; compile-only, not boot ready.')
