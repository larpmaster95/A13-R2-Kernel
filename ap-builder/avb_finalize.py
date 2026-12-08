#!/usr/bin/env python3
"""Offline AVB descriptor and hashtree generation for a prepared A13 set.
Produces signed components, never an Odin AP. No device access or trust bypass.
"""
import argparse, hashlib, json, pathlib, shutil, subprocess, sys, tempfile
from alpha64_sign import descriptors,index,name,carrier,boot_descriptor,u32,u64,selftest
from prepare_ap import NAMES,require,sha,load,save,capacity
from compatibility_gate import kernel_gate
from boot_image import parse_boot, repack, sha as bytes_sha
import gzip, tarfile
ROOT=pathlib.Path(__file__).resolve().parent
STOCK=ROOT/'alpha64-inputs'
BASE_BOOT_SHA='f97ecf44413374ec36539912fd5a598dc7f5f6aafd65bdbebee85ed846a88976'

def avb(*args):
    p=subprocess.run(['avbtool',*map(str,args)],check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    print(p.stdout,flush=True);return p.stdout

def load_boot(path):
    if path.suffix=='.tar':
        with tarfile.open(path) as t:
            require(t.getnames()==['boot.img'],'Expected original boot-only restore tar')
            return t.extractfile('boot.img').read()
    return path.read_bytes()

def build_boot(base,kernel):
    require(bytes_sha(base)==BASE_BOOT_SHA,'Only exact original Alpha64 boot template accepted')
    header,parts,page=parse_boot(base); k=kernel.read_bytes(); raw=gzip.decompress(k)
    require(raw[56:60]==b'ARMd' and b'Linux version 4.14.186-28583815' in raw,'Invalid ARM64 kernel payload')
    result=repack(header,(k,parts[1],parts[2]),page,len(base));require(len(result)==len(base),'Repacked boot exceeds known template size')
    _,after,_=parse_boot(result);require(after==(k,parts[1],parts[2]),'Boot roundtrip failed')
    return result

def sign_images(images,out,key,boot,report):
    # Preserve stock descriptors for partitions not built by this stage. The
    # Samsung trust chain cannot be established with a developer key alone.
    stock={n:(STOCK/(n+'.stock.bin')).read_bytes() for n in ('vbmeta','vbmeta_system')}
    si=index(descriptors(stock['vbmeta'])); replacement={}; sizes={}
    opts=['--algorithm','SHA256_RSA4096','--key',str(key)]
    with tempfile.TemporaryDirectory(dir=out,prefix='avb-') as t:
        w=pathlib.Path(t)
        for n in NAMES:
            src=images/(n+'.img');require(src.is_file(),'Missing '+str(src));dst=out/(n+'.img');shutil.copyfile(src,dst)
            # The retained vendor and ODM are already signed in Alpha64. Strip
            # old footer from our private copy only; fail on unknown format.
            with dst.open('rb') as f:f.seek(-64,2); footer=f.read(64)
            if footer[:4]==b'AVBf':avb('erase_footer','--image',dst)
            before=sha(dst); old_size=dst.stat().st_size
            size=((old_size+old_size//25+4*1024**2+4095)//4096)*4096
            meta=w/(n+'.vbmeta'); old=si[(1,n)]
            salt=old[164+u32(old,88):164+u32(old,88)+u32(old,92)].hex()
            require(salt,'Missing stock salt for '+n)
            avb('add_hashtree_footer','--image',dst,'--partition_name',n,'--partition_size',size,'--hash_algorithm','sha256','--block_size',4096,'--salt',salt,'--output_vbmeta_image',meta,*opts)
            avb('verify_image','--image',dst,'--key',key)
            new=index(descriptors(meta.read_bytes()))[(1,n)];require(u64(new,4)==old_size and u64(new,20)>0 and u32(new,100)==0,'Unexpected hashtree descriptor')
            h=hashlib.sha256();left=old_size
            with dst.open('rb') as f:
                while left:
                    b=f.read(min(left,8*1024**2));require(b,'Short signed image');h.update(b);left-=len(b)
            require(h.hexdigest()==before,'Filesystem bytes modified during signing')
            replacement[(1,n)]=new;sizes[n]=dst.stat().st_size
        report['signed_capacity']=capacity(sizes);require(report['signed_capacity']['fits'],'Signed partitions exceed original A13 capacity')
        replacement[(2,'boot')]=boot_descriptor(si[(2,'boot')],boot)
        pub=w/'public.pem';subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True)
        for n,original in stock.items():
            require(u32(original,120)==0,'Original flags unexpected')
            expected=[(tag,replacement.get((tag,name(tag,b)),b)) for tag,b in descriptors(original)]
            c=w/(n+'.carrier');c.write_bytes(carrier(expected));dest=out/(n+'.img')
            avb('make_vbmeta_image','--output',dest,'--include_descriptors_from_image',c,'--flags',0,'--rollback_index',u64(original,112),'--rollback_index_location',u32(original,124),*opts)
            b=dest.read_bytes();require(u32(b,120)==0 and u64(b,112)==u64(original,112) and u32(b,124)==u32(original,124),'Flags or rollback index changed')
            require(index(descriptors(b))==index(expected),'Descriptor mismatch')
            auth,aux=u64(b,12),u64(b,20); off,length=u64(b,48),u64(b,56)
            require(length==512 and off+length<=auth,'Invalid signature bounds')
            m=w/'msg';s=w/'sig';m.write_bytes(b[:256]+b[256+auth:256+auth+aux]);s.write_bytes(b[256+off:256+off+length])
            subprocess.run(['openssl','dgst','-sha256','-verify',str(pub),'-signature',str(s),str(m)],check=True)
        shutil.copyfile(pub,out/'developer-public.pem')
    report['signed_components']={p.name:sha(p) for p in out.glob('*.img')}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--images',type=pathlib.Path,required=True);p.add_argument('--kernel-results',type=pathlib.Path,required=True);p.add_argument('--kernel',type=pathlib.Path,required=True);p.add_argument('--base-boot',type=pathlib.Path,required=True);p.add_argument('--key',type=pathlib.Path,required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args()
    a.out.mkdir(exist_ok=False,parents=True);r={'status':'BLOCKED','boot_ready':False,'device_trust':'UNVERIFIED','avb_flags':0,'no_ap_created':True,'root_included':False}
    try:
        r.update(kernel_gate(a.kernel_results,a.kernel));selftest();require(a.key.is_file(),'Supply your own RSA4096 developer key; no Samsung keys supplied')
        require(shutil.which('avbtool') and shutil.which('openssl') and shutil.which('fec'),'Missing AVB host tools (including FEC)')
        boot=a.out/'boot.img';boot.write_bytes(build_boot(load_boot(a.base_boot),a.kernel));sign_images(a.images,a.out,a.key,boot,r)
        r['status']='OFFLINE SIGNED COMPONENTS ONLY - NOT A FLASHABLE RELEASE'
    except Exception as e:
        r['error']=str(e)
        for path in a.out.glob('*.img'):path.unlink()
        raise
    finally:save(a.out/'signing-report.json',r)
if __name__=='__main__':
    try:main()
    except Exception as e:print('STOP:',e,file=sys.stderr);sys.exit(2)
