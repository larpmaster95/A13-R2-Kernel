#!/usr/bin/env python3
"""Prepare offline A136B port inputs from two AP archives. No device access."""
import argparse, contextlib, hashlib, json, pathlib, shutil, sys, zipfile
from scan_ap import super_member, raw_chunks, Stream, parse_lp, find_lz4, exact, CHUNK, GiB
ROOT=pathlib.Path(__file__).resolve().parent
NAMES=('system','product','system_ext','vendor','odm')
DONOR=NAMES[:3]; BASE=NAMES[3:]; ALIGN=1048576; GROUP=6773800960; SUPER=6777995264

def require(condition,message):
    if not condition: raise ValueError(message)
def load(p): return json.loads(p.read_text(encoding='utf-8'))
def save(p,data): p.write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8')
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(8*CHUNK),b''):h.update(b)
    return h.hexdigest()
def capacity(sizes):
    require(set(sizes)==set(NAMES),'Unexpected logical partition set')
    require(all(type(n)==int and n>0 and n%4096==0 for n in sizes.values()),'Invalid image sizes')
    total=sum((n+ALIGN-1)//ALIGN*ALIGN for n in sizes.values()); reserve=64*ALIGN
    return {'sizes':sizes,'aligned_bytes':total,'reserve_bytes':reserve,'group_bytes':GROUP,'remaining_bytes_after_reserve':GROUP-total-reserve,'fits':total+reserve<=GROUP}
def metadata(path,exe):
    info={}
    with super_member(path,info) as (f,n), contextlib.closing(raw_chunks(f,n,info,exe)) as chunks:
        return parse_lp(Stream(chunks)),info

def partition_map(layout):
    parts={p['name']:p for p in layout['partitions']}
    require(len(parts)==len(layout['partitions']),'Duplicate partition names')
    return parts

def extract_many(path,parts,out,exe):
    """One streaming pass per AP; only requested logical partitions are saved."""
    names=[p['name'] for p in parts]; require(len(set(names))==len(names) and set(names)<=set(NAMES),'Unexpected partitions')
    extents=[]
    for p in parts:
        pos=0
        for e in p['extents']:
            require(e['logical_offset']==pos and e['bytes']>=0,'Bad logical extent sequence'); pos+=e['bytes']
            if e['bytes'] and e['physical_offset'] is not None:extents.append((e['physical_offset'],p['name'],e['logical_offset'],e['bytes']))
        require(pos==p['bytes'],'Wrong extent sum')
    extents.sort(); require(all(a[0]+a[3]<=b[0] for a,b in zip(extents,extents[1:])),'Physical extents overlap')
    out.mkdir(parents=True,exist_ok=False)
    try:
        with contextlib.ExitStack() as st:
            files={p['name']:st.enter_context((out/(p['name']+'.img')).open('xb')) for p in parts}
            for p in parts: files[p['name']].truncate(p['bytes'])
            f,n=st.enter_context(super_member(path)); chunks=st.enter_context(contextlib.closing(raw_chunks(f,n,lz4_exe=exe))); src=Stream(chunks)
            for physical,name,logical,left in extents:
                print(f'Extracting {name}: {left:,} bytes',flush=True);src.skip(physical-src.pos);dest=files[name];dest.seek(logical)
                while left:
                    b=exact(src,min(left,CHUNK));left-=len(b)
                    if b.count(0)==len(b):dest.seek(len(b),1)
                    else:dest.write(b)
        return {p['name']:{'bytes':p['bytes'],'sha256':sha(out/(p['name']+'.img'))} for p in parts}
    except BaseException:
        shutil.rmtree(out);raise

def fs(p):
    with p.open('rb') as f:f.seek(1024); b=f.read(128)
    if b[:4]==b'\xe2\xe1\xf5\xe0':return 'erofs'
    if b[56:58]==b'\x53\xef':return 'ext4'
    raise ValueError('Unknown filesystem: '+str(p))

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('donor',type=pathlib.Path);ap.add_argument('--base-ap',type=pathlib.Path,help='Original working Alpha64 AP TAR, NOT A14 vendor');ap.add_argument('--lz4');ap.add_argument('--out',type=pathlib.Path,default=pathlib.Path('v08-work'));ap.add_argument('--extract',action='store_true',help='Write selected logical images after capacity report');a=ap.parse_args()
    ref=load(ROOT/'reference/donor-layout.json'); base=load(ROOT/'reference/alpha64-signing-report.json'); build=load(ROOT/'reference/v07-build.json');a.out.mkdir(parents=True,exist_ok=False); report={'status':'OFFLINE - NOT FLASHABLE','kernel_static_gate_passed':build['erofs-export-regression']['static_gate_passed'],'kernel_boot_ready':build['v07-import']['boot_ready'],'missing_helper_ids':build['v07-import']['not_implemented_helper_ids'],'blockers':['Reserve/submit verifier support missing','Android 15 loader compatibility missing','Android 15 framework/vendor compatibility unverified','AVB signatures for changed images missing','No compiled kernel image in report ZIP']}
    try:
        exe=find_lz4(a.lz4); layout,info=metadata(a.donor,exe);require('A146PXXUBEYF5' in info['ap_member'],'Wrong donor AP revision');require(layout==ref['layout'],'Donor LP metadata differs from inspected firmware'); dp=partition_map(layout);report['donor']=info;report['capacity']=capacity({**{n:dp[n]['bytes'] for n in DONOR},**{n:base['partitions'][n]['bytes'] for n in BASE}});print(json.dumps(report['capacity'],indent=2),flush=True);save(a.out/'prepare-report.json',report)
        if not a.extract:return
        require(a.base_ap is not None,'--base-ap required for extraction');require(a.base_ap.stat().st_size==base['ap_bytes'] and sha(a.base_ap)==base['ap_sha256'],'Base AP must match working Alpha64 TAR hash (not its enclosing ZIP)');bl,bi=metadata(a.base_ap,exe);require(bl['super_device_bytes']==SUPER,'Wrong A13 super geometry');bp=partition_map(bl);require(set(bp)==set(NAMES),'Unexpected A13 partitions');require(shutil.disk_usage(a.out).free>=sum(report['capacity']['sizes'].values())+GiB,'Insufficient temporary space for selected logical images')
        d=extract_many(a.donor,[dp[n] for n in DONOR],a.out/'donor',exe);b=extract_many(a.base_ap,[bp[n] for n in BASE],a.out/'base',exe)
        for n in BASE:require(b[n]==base['partitions'][n],'A13 partition hash mismatch: '+n)
        for folder,entries in [('donor',d),('base',b)]:
            for n,e in entries.items():e['filesystem']=fs(a.out/folder/(n+'.img'))
        require(all(d[n]['filesystem']=='erofs' for n in DONOR),'Unexpected donor filesystem')
        report.update(donor_images=d,base_images=b,status='EXTRACTED OFFLINE INPUTS - NOT FLASHABLE')
    except Exception as e:
        report['error']=str(e);raise
    finally:save(a.out/'prepare-report.json',report)
if __name__=='__main__':
    try: main()
    except Exception as e:print('STOP:',e,file=sys.stderr);sys.exit(2)
