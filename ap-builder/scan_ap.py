#!/usr/bin/env python3
"""Streaming, read-only Samsung AP donor inventory. No ADB or device access."""
import argparse, contextlib, hashlib, io, json, os, pathlib, re, shutil, struct, subprocess, sys, tarfile, tempfile, zipfile
from donor_bpf_scan import scan as scan_bpf
MiB=1024**2; GiB=1024**3
CHUNK=MiB; MAX_SMALL=64*MiB; MAX_APEX=512*MiB

def exact(f,n):
    b=f.read(n)
    if len(b)!=n: raise EOFError(f'Unexpected EOF: wanted {n}, got {len(b)}')
    return b

def blocks(f,n):
    while n:
        b=exact(f,min(n,CHUNK)); n-=len(b); yield b

def repeat(pattern,n):
    while n:
        k=min(n,CHUNK); yield (pattern*((k+len(pattern)-1)//len(pattern)))[:k]; n-=k

class Stream:
    def __init__(self, chunks): self.it=iter(chunks); self.buf=b''; self.pos=0
    def read(self,n):
        out=[]; left=n
        while left:
            if not self.buf:
                self.buf=next(self.it,b'')
                if not self.buf: break
            part=self.buf[:left]; self.buf=self.buf[len(part):]; out.append(part); left-=len(part)
        self.pos+=n-left; return b''.join(out)
    def skip(self,n):
        if n<0: raise ValueError('Cannot seek backwards in stream')
        while n:
            k=min(n,CHUNK); exact(self,k); n-=k

@contextlib.contextmanager
def super_member(path, info=None):
    with contextlib.ExitStack() as st:
        if zipfile.is_zipfile(path):
            z=st.enter_context(zipfile.ZipFile(path)); names=[x for x in z.infolist() if not x.is_dir() and re.search(r'(^|/)AP[^/]*\.tar(?:\.md5)?$',x.filename,re.I)]
            if not names: names=[x for x in z.infolist() if not x.is_dir() and x.filename.lower().endswith(('.tar.md5','.tar'))]
            if len(names)!=1: raise ValueError('Expected exactly one AP TAR in ZIP; found '+str([x.filename for x in names]))
            f=st.enter_context(z.open(names[0])); apname=names[0].filename
        else: f=st.enter_context(open(path,'rb')); apname=path.name
        t=st.enter_context(tarfile.open(fileobj=f,mode='r|*'))
        seen=[]
        for m in t:
            seen.append({'name':m.name,'bytes':m.size})
            if m.isfile() and pathlib.PurePosixPath(m.name).name.lower() in ('super.img.lz4','super.img'):
                if info is not None: info.update({'ap_member':apname,'super_member':m.name,'super_member_bytes':m.size,'tar_members_through_super':seen})
                yield t.extractfile(m),m.name; return
        raise ValueError('No super.img or super.img.lz4 in AP TAR')

def find_lz4(explicit=None):
    if explicit:
        p=pathlib.Path(explicit).expanduser()
        if p.is_file(): return str(p.resolve())
        x=shutil.which(explicit)
        if x: return x
        raise ValueError('LZ4 executable not found: '+explicit)
    for folder in (pathlib.Path(__file__).resolve().parent, pathlib.Path.cwd()):
        for name in ('lz4.exe','lz4'):
            p=folder/name
            if p.is_file(): return str(p.resolve())
    return shutil.which('lz4.exe') or shutil.which('lz4')

def decompress(f,name,lz4_exe=None):
    if not name.lower().endswith('.lz4'):
        while b:=f.read(CHUNK): yield b
        return
    exe=find_lz4(lz4_exe)
    if not exe: raise ValueError('Put your lz4.exe beside scan-ap.cmd or specify --lz4 "C:\\Tools\\lz4.exe"')
    # The feeder writes compressed bytes while the main thread drains stdout.
    # Neither the AP nor compressed/decompressed super is saved on disk.
    import threading
    errors=[]
    with tempfile.TemporaryFile() as err:
        p=subprocess.Popen([exe,'-d','-c','-q','-'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err)
        def feed():
            try:
                while b:=f.read(CHUNK): p.stdin.write(b)
            except Exception as e: errors.append(e)
            finally:
                try: p.stdin.close()
                except OSError: pass
        worker=threading.Thread(target=feed,name='lz4-input'); worker.start()
        try:
            while b:=p.stdout.read(CHUNK): yield b
            rc=p.wait(); worker.join()
            if rc or errors:
                err.seek(0); msg=err.read(4096).decode('utf-8','replace').strip()
                raise ValueError(f'LZ4 decoder failed (exit {rc}): {msg or (str(errors[0]) if errors else "no error text")}')
        finally:
            # Metadata scans intentionally stop early: terminate the decoder
            # and join the feeder before closing the enclosing TAR/ZIP stream.
            if p.poll() is None: p.kill()
            p.stdout.close(); worker.join(); p.wait()

def raw_chunks(f,name,info=None,lz4_exe=None):
    with contextlib.closing(decompress(f,name,lz4_exe)) as chunks:
        yield from expand_raw(Stream(chunks),info)

def expand_raw(src,info=None):
    head=exact(src,4)
    if head!=b'\x3a\xff\x26\xed':
        if info is not None: info['image_format']='raw'
        yield head
        while b:=src.read(CHUNK): yield b
        return
    major,minor,fh,ch,bs,total,count,crc=struct.unpack('<HHHHIIII',exact(src,24))
    if major!=1 or not 28<=fh<=4096 or not 12<=ch<=4096 or not 512<=bs<=MiB or bs%4: raise ValueError('Invalid Android sparse header')
    src.skip(fh-28)
    if info is not None: info.update(image_format='android_sparse',expanded_bytes=bs*total,sparse_chunk_count=count,sparse_block_bytes=bs)
    emitted=0
    for _ in range(count):
        typ,_,num,size=struct.unpack('<HHII',exact(src,12)); src.skip(ch-12)
        n=num*bs; payload=size-ch
        if payload<0 or emitted+n>bs*total: raise ValueError('Invalid sparse chunk size')
        if typ==0xcac1 and payload==n: yield from blocks(src,n)
        elif typ==0xcac2 and payload==4: yield from repeat(exact(src,4),n)
        elif typ==0xcac3 and payload==0: yield from repeat(b'\0',n)
        elif typ==0xcac4 and payload==4 and n==0: exact(src,4)
        else: raise ValueError(f'Unsupported/invalid sparse chunk {typ:#x}')
        emitted+=n
    if emitted!=bs*total: raise ValueError('Sparse expanded size mismatch')

def checksum(b,off): return hashlib.sha256(b[:off]+b'\0'*32+b[off+32:]).digest()==b[off:off+32]

def parse_lp(reader,slot=0):
    prefix=exact(reader,12288)
    g=None
    for off in (4096,8192):
        x=prefix[off:off+4096]; magic,sz=struct.unpack_from('<II',x)
        if magic==0x616c4467 and 52<=sz<=4096 and checksum(x[:sz],8): g=x; break
    if g is None: raise ValueError('No valid LP geometry (checksum checked)')
    msize,slots,bs=struct.unpack_from('<III',g,40)
    if not 512<=msize<=16*MiB or msize%512 or not 1<=slots<=8 or not 0<=slot<slots: raise ValueError('Invalid metadata geometry/slot')
    reader.skip(slot*msize); m=exact(reader,msize)
    def parse(m):
        magic,major,minor,hs=struct.unpack_from('<IHHI',m)
        ts=struct.unpack_from('<I',m,44)[0]
        if magic!=0x414c5030 or major!=10 or minor>2 or not 128<=hs<=len(m) or hs+ts>len(m): raise ValueError('Invalid LP header')
        if not checksum(m[:hs],12) or hashlib.sha256(m[hs:hs+ts]).digest()!=m[48:80]: raise ValueError('LP metadata checksum mismatch')
        def table(off,minimum):
            start,count,entry=struct.unpack_from('<III',m,off)
            if entry<minimum or start+count*entry>ts: raise ValueError('Invalid LP table')
            return [m[hs+start+i*entry:hs+start+(i+1)*entry] for i in range(count)]
        devices=table(116,64)
        if len(devices)!=1: raise ValueError('Multi-device super is not supported')
        dsize=struct.unpack_from('<Q',devices[0],16)[0]
        first=struct.unpack_from('<Q',devices[0])[0]*512
        extents=table(92,24); partitions=[]
        for p in table(80,52):
            name=p[:36].split(b'\0',1)[0].decode('ascii'); attrs,idx,num,grp=struct.unpack_from('<IIII',p,36)
            if not re.fullmatch('[A-Za-z0-9_]+',name) or idx+num>len(extents): raise ValueError('Invalid partition entry')
            size=0; ranges=[]
            for e in extents[idx:idx+num]:
                sectors,typ,data,source=struct.unpack_from('<QIQI',e); n=sectors*512
                if typ not in (0,1) or (typ==0 and (source!=0 or data*512<first or data*512+n>dsize)): raise ValueError('Invalid or unsupported extent')
                ranges.append({'logical_offset':size,'physical_offset':data*512 if typ==0 else None,'bytes':n}); size+=n
            partitions.append({'name':name,'bytes':size,'attributes':attrs,'group_index':grp,'extents':ranges})
        return {'metadata_version':f'{major}.{minor}','metadata_max_bytes':msize,'slot_count':slots,'slot':slot,'logical_block_bytes':bs,'super_device_bytes':dsize,'partitions':partitions}
    try: return dict(parse(m),metadata_copy='primary')
    except ValueError:
        reader.skip((slots-1)*msize); return dict(parse(exact(reader,msize)),metadata_copy='backup')

def make_partition(path, part, dest, lz4_exe=None):
    # Reopen the compressed archive per partition. No full super/AP is written.
    ranges=sorted((e for e in part['extents'] if e['physical_offset'] is not None and e['bytes']),key=lambda e:e['physical_offset'])
    with super_member(path) as (f,name), open(dest,'wb') as out, contextlib.closing(raw_chunks(f,name,lz4_exe=lz4_exe)) as chunks:
        src=Stream(chunks); out.truncate(part['bytes'])
        for e in ranges:
            src.skip(e['physical_offset']-src.pos); out.seek(e['logical_offset']); left=e['bytes']
            while left:
                b=exact(src,min(left,CHUNK)); left-=len(b)
                if b.count(0)==len(b): out.seek(len(b),1)
                else: out.write(b)
    with open(dest,'rb') as f:
        f.seek(1024); b=f.read(64)
    return 'ext4' if b[56:58]==b'\x53\xef' else 'erofs' if b[:4]==b'\xe2\xe1\xf5\xe0' else 'unknown'

def sevenzip(explicit):
    if explicit: return str(pathlib.Path(explicit).resolve())
    for cmd in ('7z','7zz','7za'):
        x=shutil.which(cmd)
        if x: return x
    for root in (os.environ.get('ProgramFiles',''),os.environ.get('ProgramFiles(x86)','')):
        if root and (p:=pathlib.Path(root)/'7-Zip'/'7z.exe').is_file(): return str(p)
    return None

def list7(z,img):
    p=subprocess.run([z,'l','-slt','-ba','-sccUTF-8',str(img)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if p.returncode: raise ValueError('7-Zip list failed: '+p.stderr.decode('utf8','replace')[-500:])
    for block in re.split(r'\r?\n\s*\r?\n',p.stdout.decode('utf8','replace')):
        d=dict(line.split(' = ',1) for line in block.splitlines() if ' = ' in line)
        if 'Path' in d and 'Size' in d and d.get('Folder')!='+' and d['Size'].isdigit(): yield d['Path'],int(d['Size'])

def extract7(z,img,name,size,dest):
    if name.startswith(('-', '@')): raise ValueError('Unsupported member name')
    with open(dest,'wb') as out, tempfile.TemporaryFile() as err:
        p=subprocess.Popen([z,'x','-so','-spd','-y',str(img),name],stdout=subprocess.PIPE,stderr=err)
        try:
            total=0
            while b:=p.stdout.read(CHUNK):
                total+=len(b)
                if total>size: raise ValueError('Extractor exceeded listed size')
                out.write(b)
            if p.wait()!=0 or total!=size: raise ValueError('7-Zip extraction failed or size mismatch')
        finally:
            p.stdout.close()
            if p.poll() is None: p.kill(); p.wait()

def zip_member(z,name,dest,cap):
    i=z.getinfo(name)
    if i.file_size>cap or shutil.disk_usage(dest.parent).free<i.file_size+16*MiB: raise ValueError('Nested APEX member exceeds size limit or available disk space')
    with z.open(i) as src,open(dest,'wb') as out: shutil.copyfileobj(src,out,CHUNK)

def elf_details(p):
    b=p.read_bytes(); result={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
    if b[:4]==b'\x7fELF' and len(b)>=20 and b[5] in (1,2):
        result['elf_class']=b[4]*32; result['elf_machine']=struct.unpack_from(('<' if b[5]==1 else '>')+'H',b,18)[0]
        strings=re.findall(rb'[\x20-\x7e]{5,}',b)
        result['relevant_strings']=[s[:300].decode('ascii') for s in strings if re.search(rb'kernel.{0,20}version|bpfloader|netbpfload|bpf\.progs_loaded|bpf.{0,20}map|4\.19|5\.4|5\.10',s,re.I)][:200]
    return result

def classify(path,depth):
    low=path.replace('\\','/').lower(); base=low.rsplit('/',1)[-1]
    if depth==0 and base.endswith(('.apex','.capex')) and any(x in base for x in ('tethering','connectivity','netd','networkstack','bpf')): return 'apex'
    if base.endswith('.o') and ('/bpf/' in '/'+low or 'bpf' in base): return 'bpf'
    if base in ('bpfloader','netbpfload','netd','libbpf_android.so','libbpf_minimal.so','libnetdbpf.so','libbpf.so') or (base.endswith('.rc') and any(x in base for x in ('bpf','netd','connectivity'))): return 'loader'
    if base=='build.prop': return 'property'
    return None

def find_dump(explicit=None):
    if explicit:
        explicit=explicit.strip().strip('"')
        p=pathlib.Path(explicit).expanduser()
        if p.is_dir():
            for folder in (p,p/'bin'):
                for name in ('dump.erofs.exe','dump.erofs'):
                    if (candidate:=folder/name).is_file(): return str(candidate.resolve())
            raise ValueError('No dump.erofs executable in folder or its bin subfolder: '+explicit)
        if p.is_file(): return str(p.resolve())
        if shutil.which(explicit): return shutil.which(explicit)
        raise ValueError('EROFS tool not found: '+explicit)
    root=pathlib.Path(__file__).resolve().parent
    for folder in (root,root/'erofs-tools',pathlib.Path.cwd()):
        for name in ('dump.erofs.exe','dump.erofs'):
            if (p:=folder/name).is_file(): return str(p.resolve())
    return shutil.which('dump.erofs.exe') or shutil.which('dump.erofs')

def choose_dump(explicit=None):
    tool=find_dump(explicit)
    if tool or explicit or not sys.stdin.isatty(): return tool
    while True:
        try:
            location=input('Enter EROFS tools folder (or dump.erofs.exe path); Enter to skip EROFS: ').strip()
        except EOFError:
            return None
        if not location: return None
        try: return find_dump(location)
        except ValueError as e: print(e,flush=True)

def dump_cmd(tool,img,*args):
    # Cygwin understands forward-slash DOS paths; inode paths are always image-relative.
    return [tool,*args,img.resolve().as_posix()]

def dump_text(tool,img,*args):
    p=subprocess.run(dump_cmd(tool,img,*args),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    if p.returncode: raise ValueError('dump.erofs failed: '+p.stderr.decode('utf8','replace')[-600:])
    return p.stdout.decode('utf8','replace')

def dir_entries(text):
    lines=text.splitlines(); header=False
    for line in lines:
        if re.fullmatch(r'\s*NID\s+TYPE\s+FILENAME\s*',line): header=True; continue
        if not header: continue
        m=re.fullmatch(r'\s*(\d+)\s+(\d+)\s+(.+)',line)
        if not m:
            if line.strip(): raise ValueError('Unrecognized EROFS directory row')
            continue
        nid,typ,name=m.groups()
        if name in ('.','..'): continue
        if '/' in name or '\\' in name or '\x00' in name: raise ValueError('Invalid EROFS entry name')
        yield int(nid),int(typ),name
    if not header: raise ValueError('Missing EROFS directory table; require dump.erofs with --ls support')

def list_erofs(tool,img,depth):
    queue=[('/',None)]; seen=set()
    containers={'system','system_ext','product','vendor','odm','etc','bin','lib','lib64','apex','bpf','init','hw'}
    while queue:
        parent,nid=queue.pop()
        if nid is not None and nid in seen: continue
        if nid is not None: seen.add(nid)
        if len(seen)>10000: raise ValueError('Directory traversal limit exceeded')
        arg='--path=/' if nid is None else '--nid='+str(nid)
        for child,typ,name in dir_entries(dump_text(tool,img,arg,'--ls')):
            path=parent.rstrip('/')+'/'+name
            if typ==2 and (name.lower() in containers or '/bpf/' in path+'/' or '/init/' in path+'/'):
                queue.append((path,child))
            if typ==1 and classify(path,depth):
                meta=dump_text(tool,img,'--nid='+str(child))
                m=re.search(r'^Size:\s*(\d+)\b',meta,re.M)
                if not m: raise ValueError('Missing EROFS file size for '+path)
                yield path.lstrip('/'),int(m.group(1)),child

def extract_erofs(tool,img,nid,size,dest):
    with open(dest,'wb') as out, tempfile.TemporaryFile() as err:
        p=subprocess.Popen(dump_cmd(tool,img,'--nid='+str(nid),'--cat'),stdout=subprocess.PIPE,stderr=err)
        try:
            total=0
            while b:=p.stdout.read(CHUNK):
                total+=len(b)
                if total>size: raise ValueError('EROFS file exceeded inode size')
                out.write(b)
            if p.wait()!=0 or total!=size:
                err.seek(0); raise ValueError('EROFS extraction failed or size mismatch: '+err.read(600).decode('utf8','replace'))
        finally:
            p.stdout.close()
            if p.poll() is None: p.kill(); p.wait()

def scan_image(z,img,scope,work,report,depth=0,dump=None,fs='ext4'):
    selected=[]; nids={}
    if fs=='erofs':
        if not dump: raise ValueError('EROFS requires dump.erofs (1.8.5 or newer)')
        for name,size,nid in list_erofs(dump,img,depth):
            kind=classify(name,depth)
            if kind: selected.append((name,size,kind)); nids[name]=nid
    elif fs=='ext4':
        if not z: raise ValueError('EXT4 requires 7-Zip')
        for name,size in list7(z,img):
            kind=classify(name,depth)
            if kind: selected.append((name,size,kind))
    else: raise ValueError('Unsupported filesystem: '+fs)
    report['selected_files'].extend({'path':scope+'/'+n.replace('\\','/'),'bytes':s,'kind':k} for n,s,k in selected)
    for name,size,kind in selected:
        label=scope+'/'+name.replace('\\','/'); cap=MAX_APEX if kind=='apex' else MAX_SMALL
        if size>cap or shutil.disk_usage(work).free<size+16*MiB:
            report['errors'].append({'path':label,'error':'Size limit or insufficient temporary space'}); continue
        try:
            with tempfile.TemporaryDirectory(prefix='file-',dir=work) as td:
                tmp=pathlib.Path(td); f=tmp/'member'
                if fs=='erofs': extract_erofs(dump,img,nids[name],size,f)
                else: extract7(z,img,name,size,f)
                if kind=='bpf':
                    row=scan_bpf(f)
                    if row: report['objects'].append({'path':label,**row})
                    else: report['errors'].append({'path':label,'error':'Not an ELF64 BPF object'})
                elif kind=='property':
                    lines=f.read_text(errors='replace').splitlines()
                    report['properties'].append({'path':label,'lines':[l for l in lines if re.match(r'ro\..*(build\.version|build\.fingerprint|cpu\.abilist|vndk\.version|first_api_level|product\.device)',l)]})
                elif kind=='loader':
                    data=elf_details(f)
                    if label.lower().endswith('.rc'): data['init_rc_relevant_lines']=[l[:500] for l in f.read_text(errors='replace').splitlines() if re.search(r'bpf|netd|capabilities|rlimit|seclabel|critical|oneshot|disabled|reboot_on_failure',l,re.I)][:100]
                    report['loaders'].append({'path':label,**data})
                elif kind=='apex':
                    with contextlib.ExitStack() as st:
                        a=st.enter_context(zipfile.ZipFile(f))
                        if 'original_apex' in a.namelist():
                            original=tmp/'original.apex'; zip_member(a,'original_apex',original,MAX_APEX); a=st.enter_context(zipfile.ZipFile(original))
                        payload=tmp/'payload.img'; zip_member(a,'apex_payload.img',payload,MAX_APEX)
                        with payload.open('rb') as pf: pf.seek(1024); h=pf.read(64)
                        payload_fs='ext4' if h[56:58]==b'\x53\xef' else 'erofs' if h[:4]==b'\xe2\xe1\xf5\xe0' else 'unknown'
                        report['apex'].append({'path':label,'payload_filesystem':payload_fs})
                        scan_image(z,payload,label,tmp,report,depth+1,dump=dump,fs=payload_fs)
        except (OSError,ValueError,EOFError,zipfile.BadZipFile,KeyError,struct.error,RuntimeError) as e: report['errors'].append({'path':label,'error':str(e)})

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('firmware',type=pathlib.Path); ap.add_argument('--output',type=pathlib.Path,default=pathlib.Path('donor-bpf-objects.json')); ap.add_argument('--work-dir',type=pathlib.Path,default=None); ap.add_argument('--metadata-only',action='store_true'); ap.add_argument('--partition',action='append',help='Repeat to select partition(s), e.g. system or system_a. Default system/system_ext/product/vendor/odm.'); ap.add_argument('--slot',type=int,default=0); ap.add_argument('--7zip',dest='z'); ap.add_argument('--lz4',help='Path to your LZ4 CLI executable; defaults to tool folder or PATH.'); ap.add_argument('--max-temp-gib',type=float,default=0,help='Optional maximum logical partition size; larger partitions are skipped.'); ap.add_argument('--erofs',help='EROFS tools folder or path to dump.erofs.exe (1.8.5+)'); a=ap.parse_args()
    report={k:[] for k in ('objects','loaders','properties','apex','selected_files','partition_scan','errors')}; report.update(schema_version=3,firmware=a.firmware.name,note='Static evidence only. No device writes. Skipped partitions and unsupported filesystems are not evidence of absent BPF features.')
    output=a.output.resolve()
    if output==a.firmware.resolve(): ap.error('Output cannot overwrite input firmware')
    output.parent.mkdir(parents=True,exist_ok=True)
    def save(): output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    try:
        dump=None if a.metadata_only else choose_dump(a.erofs)
        report['erofs_decoder']=pathlib.Path(dump).name if dump else None
        if dump: print('Using EROFS reader: '+dump,flush=True)
        elif not a.metadata_only: print('EROFS reader not selected; EROFS partitions will be skipped.',flush=True)
        print('Reading super metadata directly from AP...',flush=True)
        with super_member(a.firmware,report) as (f,n):
            exe=find_lz4(a.lz4) if n.lower().endswith('.lz4') else None
            report['lz4_decoder']=pathlib.Path(exe).name if exe else None
            with contextlib.closing(raw_chunks(f,n,report,exe)) as chunks: report['layout']=parse_lp(Stream(chunks),a.slot)
        save(); z=sevenzip(a.z)
        if a.metadata_only:
            report['scan_mode']='metadata-only'; return 0
        if not (z or dump):
            raise ValueError('No filesystem reader found; install dump.erofs or 7-Zip.')
        report['scan_mode']='selected-partitions'; work=(a.work_dir or output.parent).resolve(); work.mkdir(parents=True,exist_ok=True)
        targets=set(a.partition or ['system','system_ext','product','vendor','odm'])
        for part in report['layout']['partitions']:
            name=part['name']; base=re.sub(r'_[ab]$','',name)
            if name not in targets and base not in targets: continue
            status={'name':name,'bytes':part['bytes']}; report['partition_scan'].append(status)
            if not part['bytes'] or part['attributes']&8: status['status']='empty or disabled'; continue
            if a.max_temp_gib>0 and part['bytes']>a.max_temp_gib*GiB or shutil.disk_usage(work).free<part['bytes']+2*GiB:
                status['status']='skipped: storage limit (partition plus 2 GiB reserve needed)'; print(name,status['status'],flush=True); continue
            try:
                print(f'Scanning {name} ({part["bytes"]/GiB:.2f} GiB); temporary image only...',flush=True)
                with tempfile.TemporaryDirectory(prefix='a13-part-',dir=work) as td:
                    tmp=pathlib.Path(td); img=tmp/'partition.img'; fs=make_partition(a.firmware,part,img,exe); status['filesystem']=fs
                    if fs not in ('ext4','erofs'): status['status']='unsupported filesystem; no file inventory'; continue
                    start=len(report['errors']); scan_image(z,img,name,tmp,report,dump=dump,fs=fs); status['status']='completed with errors' if len(report['errors'])>start else 'completed'
            except Exception as e:
                status['status']='error'; status['error']=str(e); report['errors'].append({'path':name,'error':str(e)})
            finally: save()
    except Exception as e: report['errors'].append({'error':str(e)}); print('Scan error:',e,file=sys.stderr)
    finally:
        report['helper_ids']=sorted({h for obj in report['objects'] for sec in obj['sections'] for h in sec['helper_ids']}); save(); print(f'Report: {output}\n{len(report["objects"])} BPF objects; {len(report["loaders"])} loader/config files; {len(report["errors"])} recorded issues.',flush=True)
    return 0 if 'layout' in report and (a.metadata_only or report['objects'] and report['loaders'] and not report['errors'] and all(x['status']=='completed' for x in report['partition_scan'])) else 1
if __name__=='__main__': sys.exit(main())
