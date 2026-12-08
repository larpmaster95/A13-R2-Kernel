#!/usr/bin/env python3
"""Offline LP assembly only. Does not change AVB, userdata, vendor, or boot."""
import argparse, hashlib, json, os, pathlib, re, shutil, subprocess, time, zipfile
ROOT=pathlib.Path(__file__).resolve().parent
INPUT=ROOT/'alpha62-inputs'
SUPER=6777995264
GROUP=6773800960
ALIGN=1048576
NAMES=('system','odm','product','system_ext','vendor')
ODM_SHA='36bbb19956b6da03340f8145ffdb7b2072d236c017a8581074dbada55239f544'
ALPHA5_SHA='3cd49631cec60b9814dcfefadb660e2fb5f4312a48171844ea0a2721ba5cdb72'
TOOL='a13-alpha62-tools:local'

def require(ok,msg):
    if not ok: raise RuntimeError(msg)

def log(s): print(s,flush=True)

def copyhash(source, label, size, dest=None):
    h=hashlib.sha256(); n=0; start=time.monotonic(); last=start
    while True:
        b=source.read(8*1024*1024)
        if not b: break
        h.update(b); n+=len(b)
        if dest is not None: dest.write(b)
        now=time.monotonic()
        if now-last>=5:
            log(f'{label}: {n/1048576:.1f}/{size/1048576:.1f} MiB ({100*n/max(size,1):.1f}%) {n/max(now-start,.001)/1048576:.1f} MiB/s'); last=now
    require(n==size,f'{label}: size mismatch: {n} vs {size}')
    log(f'{label}: done ({n} bytes, {time.monotonic()-start:.1f}s)')
    return h.hexdigest()

def verify(p,size,sha):
    require(p.is_file() and p.stat().st_size==size,f'Wrong size or missing: {p}')
    with p.open('rb') as f: actual=copyhash(f,p.name,size)
    require(actual==sha,f'SHA-256 mismatch: {p}')
    return actual

def aligned(n,a=ALIGN): return ((n+a-1)//a)*a

def capacity(sizes):
    require(set(sizes)==set(NAMES),'Unexpected partitions')
    require(all(n>0 and n%4096==0 for n in sizes.values()),'Images must be positive and 4 KiB aligned')
    total=sum(aligned(n) for n in sizes.values())
    require(total+64*1024**2<=GROUP,'Insufficient partition group capacity')
    return total

def run(args, capture=None):
    log('+ '+' '.join(map(str,args)))
    if capture:
        result=subprocess.run(args,check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        capture.write_text(result.stdout); log(result.stdout); return result.stdout
    subprocess.run(args,check=True)

def tool(args, capture=None):
    cmd=['docker','run','--rm','--network','none','--user',f'{os.getuid()}:{os.getgid()}','-v',f'{ROOT}:/work','-w','/work',TOOL]+args
    return run(cmd,capture)

def rp(p): return '/work/'+str(p.resolve().relative_to(ROOT))

def inspect_dump(text,sizes):
    require(re.search(r'Metadata version:\s*10\.0\b',text),'Unexpected metadata version')
    require(re.search(r'Metadata max size:\s*65536\b',text),'Wrong metadata size')
    require(re.search(r'Metadata slot count:\s*2\b',text),'Wrong metadata slot count')
    require(re.search(r'Size:\s*6777995264 bytes',text),'Wrong super device size')
    require(re.search(r'Maximum size:\s*6773800960 bytes',text),'Wrong group capacity')
    partition_table=text.split('Partition table:',1)[1].split('Super partition layout:',1)[0]
    entries=re.findall(r'Name:\s*(\w+)\s*\n\s*Group:\s*main\s*\n\s*Attributes:\s*readonly',partition_table)
    require(set(entries)==set(sizes) and len(entries)==len(sizes),'Unexpected partition names, group or attributes')

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--alpha5',type=pathlib.Path,required=True); ap.add_argument('--alpha6',type=pathlib.Path,required=True); ap.add_argument('--out',type=pathlib.Path,default=ROOT/'Alpha62-output'); a=ap.parse_args()
    out=a.out.resolve(); out.mkdir(exist_ok=False); work=ROOT/'alpha62-work'; work.mkdir(exist_ok=False)
    report={'status':'INCOMPLETE - NOT FLASHABLE','avb_compatibility':'NOT established; stock signatures not changed','runtime_storage_unlock':'NOT validated','vendor_fstab':'NOT modified','full_file_hash_comparison_alpha6':False}
    def save(): (out/'assembly-report.json').write_text(json.dumps(report,indent=2)+'\n')
    try:
        cap=json.loads((INPUT/'capacity-report.json').read_text()); a5=json.loads((INPUT/'Alpha5-report.json').read_text())
        require(cap['input_archive_sha256']==ALPHA5_SHA and cap['capacity']['fits'],'Wrong Alpha 6 source report')
        require(cap['capacity']['group_max_bytes']==GROUP,'Unexpected group size')
        require(a5['e2fsck_passed'] and not a5['unresolved_symbol_names'],'Wrong Alpha 5 report')
        sizes={n:cap['images'][n+'.img']['output_bytes'] for n in NAMES if n!='odm'}; sizes['odm']=4349952
        shas={n:cap['images'][n+'.img']['sha256'] for n in NAMES if n!='odm'}; shas['odm']=ODM_SHA
        require(shas['vendor']==a5['images']['vendor.img']['sha256'],'Vendor report mismatch')
        report.update(partitions={n:{'bytes':sizes[n],'sha256':shas[n]} for n in NAMES},group_max_bytes=GROUP,super_bytes=SUPER,metadata_slots=2,aligned_allocation=capacity(sizes))
        save()
        require(shutil.disk_usage(ROOT).free>=21*1024**3,'Need 21 GiB free after downloads for assembly and roundtrip')
        # Alpha 5 ZIP is validated while extracting only its vendor member.
        verify(a.alpha5,a.alpha5.stat().st_size,ALPHA5_SHA)
        with zipfile.ZipFile(a.alpha5) as z:
            m=z.getinfo('vendor.img'); require(m.file_size==sizes['vendor'],'Vendor length mismatch')
            with z.open(m) as f,(work/'vendor.img').open('xb') as g: actual=copyhash(f,'Extract Alpha 5 vendor',m.file_size,g)
            require(actual==shas['vendor'],'Vendor SHA mismatch')
        for n in ('system','product','system_ext'):
            source=a.alpha6/(n+'.erofs.img'); verify(source,sizes[n],shas[n]); os.link(source,work/(n+'.img'))
        verify(INPUT/'odm.img',sizes['odm'],ODM_SHA); shutil.copyfile(INPUT/'odm.img',work/'odm.img')
        # Record vendor fstab without modifying it (debugfs read-only by default).
        for f in ('fstab.mt6833','fstab.emmc'):
            result=subprocess.run(['debugfs','-R',f'cat /etc/{f}',str(work/'vendor.img')],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            (out/('vendor-'+f+'.txt')).write_text(result.stdout)
        sparse=out/'super-OFFLINE-NOT-FLASHABLE.sparse.img'
        args=['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super','--device',f'super:{SUPER}:{ALIGN}:0','--group',f'main:{GROUP}','--block-size','4096','--sparse']
        for n in NAMES: args+=['--partition',f'{n}:readonly:{sizes[n]}:main','--image',f'{n}={rp(work/(n+".img"))}']
        tool(args+['--output',rp(sparse)])
        require(sparse.is_file() and sparse.stat().st_size>0,'lpmake produced no image')
        raw=work/'super.raw.img'; tool(['simg2img',rp(sparse),rp(raw)])
        require(raw.stat().st_size==SUPER,'Expanded super size incorrect')
        for slot in (0,1):
            dump=tool(['lpdump',f'--slot={slot}',rp(raw)],out/f'lpdump-slot{slot}.txt'); inspect_dump(dump,sizes)
        extracted=work/'roundtrip'; extracted.mkdir()
        tool(['lpunpack',rp(raw),rp(extracted)])
        require({p.name for p in extracted.glob('*.img')}=={n+'.img' for n in NAMES},'Unexpected extracted partitions')
        for n in NAMES: verify(extracted/(n+'.img'),sizes[n],shas[n])
        with sparse.open('rb') as f: digest=copyhash(f,sparse.name,sparse.stat().st_size)
        (out/'SHA256SUMS').write_text(f'{digest}  {sparse.name}\n')
        report.update(status='OFFLINE SUPER ASSEMBLY VERIFIED - NOT FLASHABLE',roundtrip_verified=True,sparse_bytes=sparse.stat().st_size,sparse_sha256=digest,remaining_group_bytes=GROUP-report['aligned_allocation'])
        save(); log('Assembly and roundtrip complete. No device trust or boot validation.'); shutil.rmtree(work)
    except Exception as exc:
        report['error']=str(exc); save(); raise
if __name__=='__main__': main()
