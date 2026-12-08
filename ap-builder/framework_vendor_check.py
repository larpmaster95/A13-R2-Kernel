#!/usr/bin/env python3
"""Read-only dependency and VINTF audit for the exact prepared donor + A13 vendor.
Run from v0.8 integration builder directory. No framework binaries are replaced.
"""
import argparse, contextlib, json, pathlib, re, subprocess, tempfile, sys
from prepare_ap import load, save, sha, require, NAMES, DONOR
from compatibility_gate import mounted, run_vintf

def inspect_elf(path):
    with path.open('rb') as f: ident=f.read(20)
    require(ident[:4]==b'\x7fELF' and ident[4] in (1,2),'Not ELF: '+str(path))
    output=subprocess.check_output(['readelf','-dW',str(path)],text=True,stderr=subprocess.STDOUT)
    return {'bits':32 if ident[4]==1 else 64,'machine':int.from_bytes(ident[18:20],'little' if ident[5]==1 else 'big'),'needed':re.findall(r'\(NEEDED\).*?\[(.*?)\]',output),'sha256':sha(path)}

def find_candidates(name, bits, roots, apex):
    require(pathlib.PurePosixPath(name).name==name,'Unexpected DT_NEEDED name')
    lib='lib64' if bits==64 else 'lib'; out=[]
    for label,root in roots.items():
        for sub in (lib,lib+'/hw'):
            p=root/sub/name
            if p.is_file() and not p.is_symlink():out.append((label,p))
    if apex:
        for p in apex.glob('*/'+lib+'/'+name):
            if p.is_file() and not p.is_symlink():out.append(('apex',p))
    # Presence is not proof of permitted linker namespaces or matching exports.
    return [{'partition':label,'path':str(p),'elf':inspect_elf(p)} for label,p in out]

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('prepared',type=pathlib.Path);p.add_argument('--kernel-config',type=pathlib.Path,required=True);p.add_argument('--apex-tree',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);a=p.parse_args()
    rep={'status':'BLOCKED','framework_working':False,'root_integrated':False,'notes':['This is a dependency inventory, not a framework adaptation. No files changed.','Library presence does not establish linker namespace, symbols, SELinux or HAL compatibility.']}
    try:
        r=load(a.prepared/'prepare-report.json');require(r.get('status')=='EXTRACTED OFFLINE INPUTS - NOT FLASHABLE','Incomplete preparation')
        with tempfile.TemporaryDirectory(prefix='a13-fw-') as t, contextlib.ExitStack() as st:
            roots={}
            for n in NAMES:
                folder='donor' if n in DONOR else 'base';img=a.prepared/folder/(n+'.img');info=r[folder+'_images'][n];require(sha(img)==info['sha256'],'Unexpected image: '+n)
                target=pathlib.Path(t)/n;target.mkdir();d=st.enter_context(mounted(img,target));roots[n]=d
            root=roots['system']; system=root/'system' if (root/'system/bin').is_dir() else root
            binary=system/'bin/vold';v=inspect_elf(binary);rep['donor_vold']=v
            lookup={**roots,'system':system};rep['direct_vold_dependencies']={n:find_candidates(n,v['bits'],lookup,a.apex_tree) for n in v['needed']}
            rep['unresolved_direct_vold_dependencies']=[n for n,d in rep['direct_vold_dependencies'].items() if not any(x['elf']['bits']==v['bits'] for x in d)]
            for n in ('vold.rc','netbpfload.rc','netd.rc'):
                f=system/'etc/init'/n
                if f.is_file():rep.setdefault('init',{})[n]={'sha256':sha(f),'contents':f.read_text(errors='replace')}
            status,output,cmd=run_vintf(roots,a.kernel_config,a.apex_tree);rep.update(vintf_exit=status,vintf_output=output,vintf_command=cmd)
            rep['status']='AUDIT COMPLETE; FRAMEWORK RUNTIME NOT VALIDATED'
    except Exception as e:rep['error']=str(e);raise
    finally:save(a.report,rep)
if __name__=='__main__':
    try:main()
    except Exception as e:print('STOP:',e,file=sys.stderr);sys.exit(2)
