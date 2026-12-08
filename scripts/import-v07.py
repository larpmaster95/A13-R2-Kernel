#!/usr/bin/env python3
"""Apply real backport source changes as a three-way merge, never replace files blindly."""
import argparse, hashlib, json, pathlib, re, subprocess, sys
from conflict_bundle import capture
from replay_v07 import replay

# A deliberately bounded candidate. Changes outside this scope may still be
# necessary; compilation failures are not worked around automatically.
SCOPE = ['kernel/bpf','include/linux/bpf.h','include/linux/bpf_types.h',
 'include/linux/bpf_verifier.h','include/linux/filter.h','include/linux/btf.h',
 'include/linux/btf_ids.h','include/uapi/linux/bpf.h','include/uapi/linux/btf.h',
 'include/uapi/linux/filter.h','include/trace/events/bpf.h','include/linux/bpf-cgroup.h',
 'include/linux/bpf_lsm.h','net/core/filter.c','net/core/sock_map.c',
 'net/core/sock.c','include/net/sock.h','kernel/trace/bpf_trace.c',
 'arch/arm64/net','tools/include/uapi/linux/bpf.h','tools/include/uapi/linux/btf.h']

def run(root,*args, capture=False):
    return subprocess.run(['git','-C',str(root),*args],check=True,stdout=subprocess.PIPE if capture else None).stdout

def read(root, path):
    p=root/path
    return p.read_text(errors='replace') if p.is_file() else ''

def inspect(root, donor):
    header=read(root,'include/uapi/linux/bpf.h')
    mapper=re.search(r'#define\s+__BPF_FUNC_MAPPER\(FN\)(.*?)(?=\n\s*\n)',header,re.S)
    names=re.findall(r'FN\((\w+)\)',mapper.group(1)) if mapper else []
    old=donor['helper_ids']; missing=[i for i in old if i>=len(names)]
    checks={
      'helper_ids_present':not missing,
      'ringbuf_map_enum':'BPF_MAP_TYPE_RINGBUF' in header,
      'ringbuf_map_registration':'BPF_MAP_TYPE_RINGBUF' in read(root,'include/linux/bpf_types.h'),
      'ringbuf_build':'ringbuf.o' in read(root,'kernel/bpf/Makefile'),
      'ringbuf_implementation':all(x in read(root,'kernel/bpf/ringbuf.c') for x in ['ringbuf_map_ops','bpf_ringbuf_reserve','bpf_ringbuf_submit','bpf_ringbuf_discard','bpf_ringbuf_output','mmap']),
      'verifier_reference_tracking':all(x in read(root,'kernel/bpf/verifier.c') for x in ['acquire_reference_state','release_reference','PTR_TO_MEM']),
      'map_mmap':'map_mmap' in read(root,'kernel/bpf/syscall.c'),
      'ringbuf_helper_numbers':all(len(names)>i and names[i]==n for i,n in {125:'ktime_get_boot_ns',130:'ringbuf_output',131:'ringbuf_reserve',132:'ringbuf_submit',133:'ringbuf_discard'}.items()),
    }
    return {'checks':checks,'missing_helper_ids':missing,'helper_names':{str(i):names[i] if i<len(names) else None for i in old},'static_gate_passed':all(checks.values()),'note':'Presence checks only, not proof of safety or runtime support.'}

def main():
    p=argparse.ArgumentParser(); p.add_argument('--kernel',type=pathlib.Path,required=True); p.add_argument('--results',type=pathlib.Path,required=True); p.add_argument('--donor',type=pathlib.Path,required=True); p.add_argument('--base',default='v4.14.186'); p.add_argument('--tip',default='android-4.14-phoenix'); p.add_argument('--base-repo',default='https://github.com/gregkh/linux.git'); p.add_argument('--tip-repo',default='https://github.com/PhoenixKernel/linux.git'); p.add_argument('--patch',type=pathlib.Path); a=p.parse_args()
    k=a.kernel.resolve(); o=a.results.resolve(); o.mkdir(parents=True,exist_ok=True); donor=json.loads(a.donor.read_text()); report={'status':'started','scope':SCOPE,'before':inspect(k,donor)}
    def save(): (o/'v07-import.json').write_text(json.dumps(report,indent=2)+'\n')
    save()
    try:
        if (k/'.git').exists(): raise RuntimeError('Refusing to modify existing git tree; use fresh extracted Samsung source')
        run(k,'init','-q');run(k,'config','user.name','A13 v0.7 build');run(k,'config','user.email','a13-build@example.invalid')
        bundle=pathlib.Path(__file__).resolve().parents[1]/'compatibility/v07-replay'
        pinned=not a.patch and (bundle/'snapshot.patch').is_file()
        if a.patch:
            patch=a.patch.read_bytes(); report['source']='local reviewed patch'
        elif pinned:
            manifest=json.loads((bundle/'manifest.json').read_text())
            patch=(bundle/'snapshot.patch').read_bytes()
            report['source']='pinned snapshot from supplied integration-results; staged review only'
            report['base_commit']=manifest['base_commit'];report['tip_commit']=manifest['tip_commit']
        else:
            for name,url,ref in [('base',a.base_repo,a.base),('tip',a.tip_repo,a.tip)]:
                run(k,'remote','add',name,url)
                run(k,'config',f'remote.{name}.promisor','true')
                run(k,'config',f'remote.{name}.partialclonefilter','blob:none')
                run(k,'fetch','--no-tags','--depth=1','--filter=blob:none',name,ref)
                run(k,'update-ref',f'refs/a13/{name}','FETCH_HEAD')
            report['base_commit']=run(k,'rev-parse','refs/a13/base',capture=True).decode().strip(); report['tip_commit']=run(k,'rev-parse','refs/a13/tip',capture=True).decode().strip()
            patch=run(k,'diff','--binary','--full-index','--no-renames','refs/a13/base','refs/a13/tip','--',*SCOPE,capture=True)
            report['source']={'base':a.base_repo,'tip':a.tip_repo,'method':'scoped snapshot delta; not a complete dependency series'}
        if not patch: raise RuntimeError('Empty patch')
        (o/'v07-proposed.patch').write_bytes(patch);report['patch_sha256']=hashlib.sha256(patch).hexdigest();save()
        # Track only touched source files. Git's normal context/3-way checks
        # preserve Samsung-specific modifications or fail on conflicts.
        paths=[]
        for line in patch.decode(errors='replace').splitlines():
            if line.startswith('diff --git '):
                m=re.fullmatch(r'diff --git a/([^ ]+) b/([^ ]+)',line)
                if not m or m[1]!=m[2]: raise RuntimeError('Unsupported rename or path')
                path=m[1]
                if not any(path==s or path.startswith(s+'/') for s in SCOPE) or '..' in pathlib.PurePosixPath(path).parts: raise RuntimeError('Out-of-scope patch: '+path)
                if (k/path).is_symlink(): raise RuntimeError('Symlink target: '+path)
                paths.append(path)
        if not paths: raise RuntimeError('No patch paths')
        report['touched_paths']=paths;save()
        existing=[x for x in paths if (k/x).is_file()]
        if existing: run(k,'add','-f','--',*existing)
        run(k,'commit','-q','--allow-empty','-m','Samsung source before backport')
        # Local reviewed patches must apply directly to the exact Samsung base.
        # Never fall back to another implicit merge for reviewed resolutions.
        apply_args=['apply','--index','--whitespace=nowarn']
        if not a.patch: apply_args.append('--3way')
        try:
            if pinned:
                entries=replay(k,o,bundle,patch,paths)
                report['replay_counts']={x:sum(e['status']==x for e in entries) for x in sorted({e['status'] for e in entries})}
                if any(e['status'].startswith('blocked') for e in entries):
                    raise RuntimeError('Pinned replay contains unresolved files; build prohibited')
                # Even a clean textual replay of this broad snapshot is not a
                # dependency-complete backport. Require a reviewed local patch.
                raise RuntimeError('Snapshot replay is for source review only; a dependency-reviewed patch is required')
            else:
                run(k,*apply_args,str(o/'v07-proposed.patch'))
        except (subprocess.CalledProcessError,RuntimeError):
            try:
                manifest=capture(k,o/'v07-conflicts',paths,patch,report)
                report['conflicts']=manifest['conflicts'];report['conflict_bundle']='v07-conflicts/manifest.json'
            except Exception as bundle_error:
                report['conflict_capture_error']=str(bundle_error)
            raise
        if run(k,'ls-files','-u',capture=True): raise RuntimeError('Unmerged index remains')
        (o/'v07-applied.patch').write_bytes(run(k,'diff','--cached','--binary','--full-index',capture=True))
        report['after']=inspect(k,donor)
        if not report['after']['static_gate_passed']: raise RuntimeError('Incomplete BPF implementation; inspect gate results')
        report['status']='applied_static_gate_passed'; save();return 0
    except (RuntimeError,subprocess.CalledProcessError,OSError) as exc:
        report['status']='blocked';report['error']=str(exc)
        if (k/'.git').exists():
            report['git_status']=run(k,'status','--short','--untracked-files=no',capture=True).decode(errors='replace')
        save(); print('STOP:',exc,file=sys.stderr);return 2
if __name__=='__main__': sys.exit(main())
