#!/usr/bin/env python3
"""Build a developer-signed experimental Odin AP, not a Samsung-trusted release."""
import argparse, hashlib, json, os, pathlib, shutil, struct, subprocess, tarfile, tempfile
from alpha62_super import ROOT, NAMES, GROUP, SUPER, ALIGN, verify, capacity, tool, rp, inspect_dump, aligned, log, require, copyhash
I=ROOT/'alpha64-inputs'
CHANGED=('system','product','system_ext','vendor')

def u32(b,o): return struct.unpack_from('>I',b,o)[0]
def u64(b,o): return struct.unpack_from('>Q',b,o)[0]
def descriptors(b):
    require(b[:4]==b'AVB0' and len(b)>=256,'Bad AVB header')
    auth,aux=u64(b,12),u64(b,20); off,length=u64(b,96),u64(b,104)
    require(256+auth+aux<=len(b) and off+length<=aux,'Invalid AVB bounds')
    d=b[256+auth+off:256+auth+off+length]; out=[]; pos=0
    while pos<len(d):
        require(pos+16<=len(d),'Truncated descriptor')
        tag,size=struct.unpack_from('>QQ',d,pos); end=pos+16+size
        require(end<=len(d) and size%8==0,'Bad descriptor length')
        out.append((tag,d[pos+16:end])); pos=end
    return out

def name(t,b):
    if t==1: offset,n=164,u32(b,88)
    elif t==2: offset,n=116,u32(b,40)
    elif t==4: offset,n=76,u32(b,4)
    elif t==0: offset,n=16,u64(b,0)
    else: raise RuntimeError(f'Unexpected stock descriptor type {t}')
    require(offset+n<=len(b),'Descriptor name out of range')
    return b[offset:offset+n].decode('ascii')

def index(ds):
    result={(t,name(t,b)):b for t,b in ds}; require(len(result)==len(ds),'Duplicate descriptors'); return result

def carrier(ds):
    data=b''.join(struct.pack('>QQ',t,len(b))+b for t,b in ds)
    h=bytearray(256); struct.pack_into('>4sIIQQI',h,0,b'AVB0',1,0,0,aligned(len(data),64),0)
    struct.pack_into('>QQ',h,96,0,len(data))
    return bytes(h)+data.ljust(aligned(len(data),64),b'\0')

def boot_descriptor(old,boot):
    b=bytearray(old); n,s,d=u32(b,40),u32(b,44),u32(b,48)
    require(b[8:40].rstrip(b'\0')==b'sha256' and d==32 and name(2,b)=='boot','Unexpected boot descriptor')
    start=116+n; salt=b[start:start+s]; h=hashlib.sha256(salt)
    with boot.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    struct.pack_into('>Q',b,0,boot.stat().st_size); b[start+s:start+s+d]=h.digest(); return bytes(b)

def avb(*args): return tool(['avbtool',*map(str,args)])
def digest(p):
    with p.open('rb') as f:return copyhash(f,p.name,p.stat().st_size)

def selftest():
    for n in ('vbmeta','vbmeta_system'):
        b=(I/(n+'.stock.bin')).read_bytes(); ds=descriptors(b)
        require(u32(b,120)==0 and u32(b,124)==0,'Unexpected stock flags/location')
        require(index(descriptors(carrier(ds)))==index(ds),'Descriptor roundtrip failed')
        require(set(name(t,x) for t,x in ds if t==1)==set(NAMES),'Unexpected hashtree list')
        log(f'{n}: {len(ds)} descriptors; trailing bytes={len(b)-256-u64(b,12)-u64(b,20)}')
    a=index(descriptors((I/'vbmeta.stock.bin').read_bytes())); b=index(descriptors((I/'vbmeta_system.stock.bin').read_bytes()))
    require(all(a[(1,n)]==b[(1,n)] for n in NAMES),'Stock hashtree metadata differs')
    log('Stock descriptor tests passed')

def main():
    p=argparse.ArgumentParser();p.add_argument('--self-test',action='store_true');p.add_argument('--source',type=pathlib.Path);a=p.parse_args();selftest()
    if a.self_test:return
    require(a.source is not None,'--source required'); src=a.source.resolve(); out=ROOT/'Alpha64-output'; out.mkdir(); work=ROOT/'alpha64-work'; work.mkdir()
    rep={'status':'INCOMPLETE','device_trust':'UNVERIFIED; Samsung proprietary trailer not reproduced','runtime_storage_unlock':'UNVERIFIED','full_hardware_support':'UNVERIFIED','avb_flags':0,'signing':'developer RSA4096, not Samsung','device_writes':False}
    def save(): (out/'signing-report.json').write_text(json.dumps(rep,indent=2)+'\n')
    save()
    try:
        r=json.loads((I/'integration-report.json').read_text()); require(r['roundtrip_verified'],'Unverified input')
        superp=src/'super-OFFLINE-NOT-FLASHABLE.sparse.img'; boot=src/'boot-OFFLINE-NOT-FLASHABLE.bin'
        verify(superp,r['super_bytes'],r['super_sha256']); verify(boot,boot.stat().st_size,r['boot_sha256'])
        require(shutil.disk_usage(ROOT).free>=20*1024**3,'Need 20 GiB free after download')
        raw=work/'old.raw'; tool(['simg2img',rp(superp),rp(raw)]); require(raw.stat().st_size==SUPER,'Bad super geometry')
        parts=work/'parts'; parts.mkdir(); tool(['lpunpack',rp(raw),rp(parts)]); raw.unlink()
        for n in NAMES: verify(parts/(n+'.img'),r['partitions'][n]['bytes'],r['partitions'][n]['sha256'])
        stock={n:descriptors((I/(n+'.stock.bin')).read_bytes()) for n in ('vbmeta','vbmeta_system')}; stock_index=index(stock['vbmeta'])
        # Key is temporary; never uploaded. Optional repository secret permits stable future builds.
        key=work/'signing.pem'; secret=os.environ.get('A13_AVB_KEY','')
        if secret:key.write_text(secret+'\n');os.chmod(key,0o600)
        else:
            subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:4096','-out',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);os.chmod(key,0o600)
        public=out/'developer-avb-public.pem';subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(public)],check=True)
        sign=['--algorithm','SHA256_RSA4096','--key',rp(key),'--flags','0']
        # FEC is optional error correction, not the integrity hashtree. Keep it when available.
        fec=subprocess.run(['docker','run','--rm','--network','none','a13-alpha62-tools:local','sh','-c','command -v fec'],stdout=subprocess.DEVNULL).returncode==0
        rep['modified_partition_fec']=fec;save()
        replacement={}; sizes={}; hashes={}
        for n in NAMES:
            path=parts/(n+'.img'); oldsize=path.stat().st_size
            if n in CHANGED:
                log('Signing '+n); old=stock_index[(1,n)]; salt=old[164+u32(old,88):164+u32(old,88)+u32(old,92)].hex()
                # Generous 4% reserve covers SHA256 tree, 2-root FEC, footer and metadata.
                size=aligned(oldsize+oldsize//25+4*1024**2,4096)
                meta=work/(n+'.vbmeta'); args=['add_hashtree_footer','--image',rp(path),'--partition_name',n,'--partition_size',str(size),'--hash_algorithm','sha256','--block_size','4096','--salt',salt,'--output_vbmeta_image',rp(meta),*sign]
                if not fec:args+=['--do_not_generate_fec']
                avb(*args); avb('verify_image','--image',rp(path),'--key',rp(key))
                ds=index(descriptors(meta.read_bytes())); new=ds[(1,n)];require(u64(new,4)==oldsize and u64(new,20)>0 and u32(new,100)==0,'Unexpected new hashtree descriptor')
                replacement[(1,n)]=new
                # Ensure signing did not alter any original filesystem byte.
                h=hashlib.sha256(); remaining=oldsize
                with path.open('rb') as f:
                    while remaining:
                        data=f.read(min(remaining,8*1024**2));require(data,'Short signed image');h.update(data);remaining-=len(data)
                require(h.hexdigest()==r['partitions'][n]['sha256'],'Filesystem data changed during signing')
            sizes[n]=path.stat().st_size; hashes[n]=digest(path)
        replacement[(2,'boot')]=boot_descriptor(stock_index[(2,'boot')],boot)
        rep['allocated_bytes']=capacity(sizes);rep['remaining_bytes']=GROUP-rep['allocated_bytes'];save()
        for n,ds in stock.items():
            expected=[(t,replacement.get((t,name(t,b)),b)) for t,b in ds]; c=work/(n+'.carrier');c.write_bytes(carrier(expected)); dest=work/(n+'.img')
            avb('make_vbmeta_image','--output',rp(dest),'--include_descriptors_from_image',rp(c),*sign,'--rollback_index','0','--rollback_index_location','0')
            data=dest.read_bytes();require(u32(data,120)==0 and index(descriptors(data))==index(expected),'Generated metadata does not match expected descriptors')
            # Independently verify the signature over header + auxiliary block, without requiring unavailable unchanged bootloader images.
            auth=u64(data,12); aux=u64(data,20); s_off,s_len=u64(data,48),u64(data,56); require(s_len==512 and s_off+s_len<=auth,'Bad signature bounds')
            message=work/'message.bin';sig=work/'signature.bin';message.write_bytes(data[:256]+data[256+auth:256+auth+aux]);sig.write_bytes(data[256+s_off:256+s_off+s_len]);subprocess.run(['openssl','dgst','-sha256','-verify',str(public),'-signature',str(sig),str(message)],check=True)
        key.unlink();rep['developer_signatures_verified']=True;save()
        sparse=work/'super.img';args=['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super','--device',f'super:{SUPER}:{ALIGN}:0','--group',f'main:{GROUP}','--block-size','4096','--sparse']
        for n in NAMES:args+=['--partition',f'{n}:readonly:{sizes[n]}:main','--image',f'{n}={rp(parts/(n+".img"))}']
        tool(args+['--output',rp(sparse)]);shutil.rmtree(parts)
        raw=work/'new.raw';tool(['simg2img',rp(sparse),rp(raw)]);require(raw.stat().st_size==SUPER,'Bad output geometry')
        for slot in (0,1):inspect_dump(tool(['lpdump',f'--slot={slot}',rp(raw)],out/f'lpdump-slot{slot}.txt'),sizes)
        parts.mkdir();tool(['lpunpack',rp(raw),rp(parts)]);raw.unlink()
        for n in NAMES:verify(parts/(n+'.img'),sizes[n],hashes[n])
        shutil.rmtree(parts)
        ap=out/'A136B_OneUI61_ARM64_Alpha64_EXPERIMENTAL_AP.tar'; entries={'boot.img':boot,'super.img':sparse,'vbmeta.img':work/'vbmeta.img','vbmeta_system.img':work/'vbmeta_system.img'}
        with tarfile.open(ap,'w',format=tarfile.GNU_FORMAT) as tar:
            for n,path in entries.items():log('Packing '+n);tar.add(path,arcname=n,recursive=False)
        with tarfile.open(ap) as tar:
            require(tar.getnames()==list(entries),'Wrong AP members')
            for n,path in entries.items():
                with tar.extractfile(n) as f:actual=copyhash(f,n,path.stat().st_size)
                require(actual==digest(path),'AP member mismatch: '+n)
        rep.update(status='DEVELOPER SIGNED EXPERIMENTAL AP - DEVICE TRUST NOT VALIDATED',roundtrip_verified=True,ap_sha256=digest(ap),ap_bytes=ap.stat().st_size,partitions={n:{'bytes':sizes[n],'sha256':hashes[n]} for n in NAMES});save();(out/'SHA256SUMS').write_text(f"{rep['ap_sha256']}  {ap.name}\n");shutil.rmtree(work)
    except Exception as e:rep['error']=str(e);save();raise
    finally:
        (work/'signing.pem').unlink(missing_ok=True)
if __name__=='__main__':main()
