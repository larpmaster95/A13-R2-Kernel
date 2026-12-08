#!/usr/bin/env python3
"""Apply exact-source networking query patch, after restricted ringbuf patch."""
import argparse, hashlib, json, os, subprocess
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,required=True);p.add_argument('--results',type=Path,required=True);a=p.parse_args()
root=Path(__file__).resolve().parents[1]; k=a.kernel.resolve(); a.results.mkdir(parents=True,exist_ok=True)
m=json.loads((root/'compatibility/cgroup-query-manifest.json').read_text());patch=root/'compatibility/cgroup-query.patch'
def check(which):
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
    bad=[n for n,v in m.items() if digest(k/n)!=v[which]]
    if bad: raise SystemExit(f'Query {which} source mismatch: {bad}')
check('before');env={x:y for x,y in os.environ.items() if not x.startswith('GIT_')};env['GIT_CEILING_DIRECTORIES']=str(k.parent)
for options in (['--check'],[]):subprocess.run(['git','apply','--whitespace=error',*options,str(patch)],cwd=k,env=env,check=True)
check('after'); (a.results/'cgroup-query-applied.patch').write_bytes(patch.read_bytes());(a.results/'cgroup-query.json').write_text(json.dumps({'source_hashes_passed':True,'files':len(m),'command':16,'attachment_types':[0,1,2,3],'runtime_validated':False,'bind_connect_udp_hooks':False,'boot_ready':False},indent=2)+'\n')
