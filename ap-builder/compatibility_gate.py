#!/usr/bin/env python3
"""Offline compatibility checks for exact A13 images; no phone writes."""
import argparse, contextlib, json, pathlib, re, subprocess, sys
from prepare_ap import NAMES, require, load, save, sha
from prepare_ap import fs

@contextlib.contextmanager
def mounted(image, point):
    subprocess.run(["mount","-t",fs(image),"-o","loop,ro,nosuid,nodev,noexec",str(image),str(point)],check=True)
    try: yield point
    finally: subprocess.run(["umount",str(point)],check=True)

REQUIRED_HELPERS={130,131,132,133}
def kernel_gate(root, image):
    r=load(root/'v07-import.json'); a=load(root/'erofs-export-regression.json')
    missing=REQUIRED_HELPERS-set(r.get('implemented_helper_ids',[]))
    require(not missing, f'Kernel lacks required ring-buffer helper IDs: {sorted(missing)}')
    require(r.get('boot_ready') is True, 'Source/compile candidate is explicitly NOT boot-ready; verifier, loader and framework validation are outstanding')
    require(a.get('static_gate_passed') is True and a.get('verified_references')==1085 and a.get('release_matches') is True and not a.get('changed') and not a.get('removed'), 'Kernel ABI regression check did not pass')
    require((root/'kernelrelease.txt').read_text().strip()=='4.14.186-28583815','Wrong kernel release')
    h=[x.split()[0] for x in (root/'image-hashes.txt').read_text().splitlines() if x.split()[-1].endswith('/Image.gz')]
    require(len(h)==1 and sha(image)==h[0],'Kernel image does not match CI artifact')
    config=root/'final-config.txt'; c=config.read_text().splitlines()
    require(all(f'CONFIG_{n}=y' in c for n in ('BPF','BPF_SYSCALL','CGROUP_BPF','BPF_JIT','EROFS_FS','SECURITY_SELINUX')),'Required kernel configuration missing')
    # A source inventory and symbols are NOT a verifier safety test. The gate
    # blocks known incomplete builds; it cannot establish runtime safety.
    return {'kernel_sha256':h[0], 'kernel_static_checks':True,'runtime_verifier_safety':'UNVERIFIED'}

def run_vintf(trees, config, apex_tree=None, tool='checkvintf'):
    args=[tool,'--check-compat','--kernel',f'4.14.186:{config}', '--property','ro.product.first_api_level=30']
    for n in NAMES:
        d=trees[n]
        if n=='system' and (d/'system/etc/vintf').is_dir(): d=d/'system'
        require((d/'etc/vintf').is_dir() or n in ('product','system_ext','odm'),f'Missing VINTF directory for {n}')
        args+=['--dirmap',f'/{n}:{d}']
    require(apex_tree and apex_tree.is_dir(),'Supply the extracted APEX VINTF tree from these exact images using AOSP apex_host; no fallback to an empty /apex')
    args+=['--dirmap',f'/apex:{apex_tree}']
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    return p.returncode,p.stdout,args

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel-results',type=pathlib.Path,required=True);p.add_argument('--kernel',type=pathlib.Path,required=True);p.add_argument('--images',type=pathlib.Path);p.add_argument('--apex-tree',type=pathlib.Path);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args();r={'status':'BLOCKED','boot_ready':False}
    try:
        r.update(kernel_gate(a.kernel_results,a.kernel));require(a.images is not None,'Missing rebuilt mixed partition images')
        import tempfile
        with tempfile.TemporaryDirectory(prefix='a13-vintf-') as t,contextlib.ExitStack() as stack:
            roots={}
            for n in NAMES:
                d=pathlib.Path(t)/n;d.mkdir();roots[n]=stack.enter_context(mounted(a.images/(n+'.img'),d))
            status,output,cmd=run_vintf(roots,a.kernel_results/'final-config.txt',a.apex_tree)
            r.update(vintf_exit=status,vintf_output=output,vintf_command=cmd)
            require(status==0 and re.search(r'^COMPATIBLE\s*$',output,re.M),'VINTF compatibility check failed; actual framework/HAL changes required')
        r['status']='STATIC COMPATIBILITY CHECKS PASSED; NOT RUNTIME VALIDATED'
    except Exception as e:r['error']=str(e);raise
    finally:save(a.report,r)
if __name__=='__main__':
    try:main()
    except Exception as e:print('STOP:',e,file=sys.stderr);sys.exit(2)
