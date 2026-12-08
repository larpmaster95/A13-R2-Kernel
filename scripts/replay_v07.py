"""Replay the pinned v0.7 snapshot in independent transactions.
Only exact, hash-checked input files are accepted. No unresolved merge can build.
"""
import hashlib,json,pathlib,re,subprocess

def sha(b):return hashlib.sha256(b).hexdigest()
def oid(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def git(k,*args,data=None):return subprocess.run(['git','-C',str(k),*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE)

def replay(k,output,bundle,patch,paths):
    meta=json.loads((bundle/'manifest.json').read_text())
    if sha(patch)!=meta['patch_sha256']:raise RuntimeError('Pinned patch hash mismatch')
    blocks={}
    for block in re.split(rb'(?m)(?=^diff --git )',patch):
        if not block:continue
        m=re.match(rb'diff --git a/(\S+) b/(\S+)\n',block)
        if not m or m[1]!=m[2]:raise RuntimeError('Unexpected patch path')
        path=m[1].decode();blocks[path]=block
    if set(paths)!=set(blocks) or set(paths)!=set(meta['originals']):raise RuntimeError('Snapshot paths mismatch')
    # Check the complete input before modifying anything.
    for path in paths:
        f=k/path; actual=sha(f.read_bytes()) if f.is_file() else None
        if actual!=meta['originals'][path]:raise RuntimeError('Samsung input hash mismatch: '+path)
    output.mkdir(parents=True,exist_ok=True); results=[]
    for path in paths:
        block=blocks[path];f=k/path
        m=re.search(rb'(?m)^index ([0-9a-f]{40})\.\.([0-9a-f]{40})',block)
        if not m:raise RuntimeError('Missing full blob IDs: '+path)
        old,new=map(bytes.decode,m.groups()); rec={'path':path,'base_oid':old,'incoming_oid':new}
        original=f.read_bytes() if f.is_file() else None
        base=bundle/'base'/path
        if base.is_file():
            data=base.read_bytes()
            if oid(data)!=old:raise RuntimeError('Base blob hash mismatch: '+path)
            r=git(k,'hash-object','-w','--stdin',data=data)
            if r.returncode or r.stdout.decode().strip()!=old:raise RuntimeError('Could not register base blob: '+path)
        if path in meta['resolutions']:
            data=(bundle/'resolved'/path).read_bytes()
            if sha(data)!=meta['resolutions'][path]['sha256']:raise RuntimeError('Resolution hash mismatch: '+path)
            f.write_bytes(data);r=git(k,'add','-f','--',path)
            if r.returncode:raise RuntimeError('Could not stage resolution: '+path)
            rec['status']=meta['resolutions'][path].get('kind','reviewed_header')
        elif new=='0'*40:
            # This snapshot deletes socket-map and tracing infrastructure. Do not
            # approve deletions until all dependent subsystems have been reviewed.
            rec['status']='blocked_deletion';rec['detail']='Deletion requires dependency review; original retained.'
        else:
            # --include restricts git apply to exactly one path; the full patch
            # is supplied through stdin to preserve the original hunk context.
            args=['apply','--index','--whitespace=nowarn']
            if old!='0'*40 and (base.is_file() or (original is not None and oid(original)==old)):
                args.append('--3way')
            r=git(k,*args,'-',data=block)
            rec['detail']=r.stderr.decode(errors='replace')
            rec['status']='merged' if r.returncode==0 else 'blocked_merge'
        results.append(rec)
        if rec['status'].startswith('blocked'):
            f2=output/'per-file'/path;f2.parent.mkdir(parents=True,exist_ok=True);f2.with_name(f2.name+'.patch').write_bytes(block)
    (output/'v07-replay.json').write_text(json.dumps(results,indent=2)+'\n')
    return results
