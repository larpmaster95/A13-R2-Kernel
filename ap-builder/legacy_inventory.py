"""Inventory and legacy EROFS checks reused from Alpha 6."""
import datetime, hashlib, os, stat, struct, time
MIB=1024**2
INTERVAL=10
START=time.monotonic()

def log(message):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S UTC')
    print(f'[{stamp} | +{time.monotonic()-START:.1f}s] {message}', flush=True)


def sha(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def inventory(root):
    result={}; links={}
    start=last=time.monotonic(); bytes_read=0
    log(f'START inventory: {root}')
    def walk(path, rel):
        nonlocal last, bytes_read
        st=path.lstat(); m=st.st_mode
        item={'mode':m,'uid':st.st_uid,'gid':st.st_gid,'xattrs':{n:os.getxattr(path,n,follow_symlinks=False).hex() for n in sorted(os.listxattr(path,follow_symlinks=False))}}
        if stat.S_ISREG(m):
            item.update(size=st.st_size,sha256=sha(path))
            bytes_read+=st.st_size
        elif stat.S_ISLNK(m): item['target']=os.readlink(path)
        elif stat.S_ISCHR(m) or stat.S_ISBLK(m): item['rdev']=st.st_rdev
        elif not (stat.S_ISDIR(m) or stat.S_ISFIFO(m)): raise ValueError(f'Unsupported inode: {rel}')
        if not stat.S_ISDIR(m) and st.st_nlink>1:
            item['hardlink_first']=links.setdefault((st.st_dev,st.st_ino),rel)
            item['nlink']=st.st_nlink
        result[rel]=item
        now=time.monotonic()
        if now-last>=INTERVAL:
            log(f'Inventory: {len(result):,} entries, {bytes_read/MIB:.1f} MiB hashed, elapsed {now-start:.1f}s')
            last=now
        if stat.S_ISDIR(m):
            for child in sorted(path.iterdir(),key=lambda p:p.name): walk(child,rel+'/'+child.name if rel!='.' else child.name)
    walk(root,'.')
    log(f'DONE inventory: {len(result):,} entries, {bytes_read/MIB:.1f} MiB hashed, elapsed {time.monotonic()-start:.1f}s')
    return result


def features(path):
    with open(path,'rb') as f: f.seek(1024); sb=f.read(128)
    if len(sb)!=128 or struct.unpack_from('<I',sb)[0]!=0xe0f5e1e2: raise ValueError('Not an EROFS superblock')
    incompatible=struct.unpack_from('<I',sb,80)[0]
    if sb[12]!=12 or incompatible & ~1: raise ValueError(f'Unsupported EROFS block size or feature bits: {sb[12]}, {incompatible:#x}')
    return {'block_size':1<<sb[12],'feature_incompat':hex(incompatible)}

