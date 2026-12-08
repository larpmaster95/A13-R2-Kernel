#!/usr/bin/env python3
"""Linux offline EROFS rebuild and A13 geometry assembly. Never produces a flashable AP."""
import argparse, contextlib, json, os, pathlib, shutil, subprocess, tempfile, sys
from prepare_ap import ROOT, NAMES, DONOR, BASE, SUPER, GROUP, ALIGN, capacity, require, sha, load, save, fs
from legacy_inventory import inventory, features
from device_identity import change_product_tree

def run(*args):
    print('+',' '.join(map(str,args)),flush=True); subprocess.run([str(x) for x in args],check=True)
@contextlib.contextmanager
def mounted(img,point):
    run('mount','-t','erofs','-o','loop,ro,nosuid,nodev,noexec',img,point)
    try:yield point
    finally:run('umount',point)

@contextlib.contextmanager
def mounted_any(img,point):
    run('mount','-t',fs(img),'-o','loop,ro,nosuid,nodev,noexec',img,point)
    try:yield point
    finally:run('umount',point)

def verify_image(p,expected):
    require(p.is_file() and p.stat().st_size==expected['bytes'] and sha(p)==expected['sha256'],'Input hash mismatch: '+str(p))

def rebuild(src,dst,work,vendor=None):
    with tempfile.TemporaryDirectory(dir=work,prefix='mount-') as d:
        a=pathlib.Path(d)/'source';b=pathlib.Path(d)/'rebuilt';a.mkdir();b.mkdir()
        with mounted(src,a):
            before=inventory(a)
            source=a; identity=None
            if vendor is not None:
                # Modify only an offline private copy of the product partition.
                staging=pathlib.Path(d)/'product-copy'; vm=pathlib.Path(d)/'vendor';vm.mkdir()
                run('cp','-a','--preserve=all',a,staging)
                require(inventory(staging)==before,'Staged product metadata differs')
                with mounted_any(vendor,vm):identity=change_product_tree(staging,vm)
                expected=before[identity['path']].copy();expected.update(size=identity['size'],sha256=identity['sha256']);before[identity['path']]=expected
                require(inventory(staging)==before,'Unexpected change outside device identity')
                source=staging
            run('mkfs.erofs','-zlz4hc,12','-C4096','-Elegacy-compress',dst,source)
            props=features(dst);run('fsck.erofs',dst)
            with mounted(dst,b):after=inventory(b)
            require(before==after,'Filesystem data, mode, owner, links or xattrs changed during EROFS rebuild')
    return {'bytes':dst.stat().st_size,'sha256':sha(dst),'legacy_erofs':props,'verified_entries':len(before),'identity_adaptation':identity}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('prepared',type=pathlib.Path);a.add_argument('--out',type=pathlib.Path,required=True);a.add_argument('--assemble',action='store_true');a.add_argument('--adapt-device-identity',action='store_true',help='Change only the confirmed donor product device property');args=a.parse_args();source=args.prepared.resolve();out=args.out.resolve();out.mkdir(parents=True,exist_ok=False)
    rep={'status':'OFFLINE ONLY - NOT FLASHABLE','images':{},'blockers':['BPF reserve/submit and Android 15 loader not integrated','Donor framework/vendor runtime compatibility not tested','AVB not regenerated','No boot image generated']};report=out/'rebuild-report.json'
    try:
        require(sys.platform.startswith('linux') and os.geteuid()==0,'Run on Linux with root privileges for read-only loop mounts')
        for tool in ['mount','umount','mkfs.erofs','fsck.erofs']+(['lpmake','lpunpack','simg2img'] if args.assemble else []):require(shutil.which(tool),'Missing host tool: '+tool)
        r=load(source/'prepare-report.json');require(r['status']=='EXTRACTED OFFLINE INPUTS - NOT FLASHABLE','Extract AP inputs first')
        require(shutil.disk_usage(out).free>=sum(r['capacity']['sizes'].values())+1024**3,'Not enough free space to rebuild partitions')
        for n in BASE:verify_image(source/'base'/(n+'.img'),r['base_images'][n])
        for n in DONOR:
            p=source/'donor'/(n+'.img');verify_image(p,r['donor_images'][n]);dst=out/(n+'.img');rep['images'][n]=rebuild(p,dst,out,(source/'base'/'vendor.img') if args.adapt_device_identity and n=='product' else None);verify_image(p,r['donor_images'][n]);save(report,rep)
        for n in BASE:
            p=source/'base'/(n+'.img');verify_image(p,r['base_images'][n]);rep['images'][n]=r['base_images'][n]
        rep['capacity']=capacity({n:v['bytes'] for n,v in rep['images'].items()});save(report,rep);print(json.dumps(rep['capacity'],indent=2),flush=True)
        require(rep['capacity']['fits'],'Rebuilt images still exceed A13 capacity. No super written. Do not delete system/security components blindly.')
        if not args.assemble:return
        require(shutil.disk_usage(out).free>=SUPER*3+1024**3,'Need about 20 GiB additional free space for super roundtrip')
        image=out/'super-OFFLINE-NOT-FLASHABLE.sparse.img';paths={n:(out if n in DONOR else source/'base')/(n+'.img') for n in NAMES}
        argv=['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super','--device',f'super:{SUPER}:{ALIGN}:0','--group',f'main:{GROUP}','--block-size','4096','--sparse']
        for n in NAMES:argv+=['--partition',f'{n}:readonly:{paths[n].stat().st_size}:main','--image',f'{n}={paths[n]}']
        try:
            run(*argv,'--output',image)
            with tempfile.TemporaryDirectory(dir=out,prefix='roundtrip-') as d:
                raw=pathlib.Path(d)/'super.raw';parts=pathlib.Path(d)/'parts';parts.mkdir();run('simg2img',image,raw);require(raw.stat().st_size==SUPER,'Bad expanded super size');run('lpunpack',raw,parts)
                for n in NAMES:verify_image(parts/(n+'.img'),rep['images'][n])
            rep.update(super_bytes=image.stat().st_size,super_sha256=sha(image),roundtrip_verified=True)
        except BaseException:
            image.unlink(missing_ok=True);raise
    except Exception as e:rep['error']=str(e);raise
    finally:save(report,rep)
if __name__=='__main__':
    try:main()
    except Exception as e:print('STOP:',e,file=sys.stderr);sys.exit(2)
