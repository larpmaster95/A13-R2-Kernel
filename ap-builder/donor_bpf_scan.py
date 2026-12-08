#!/usr/bin/env python3
"""Read-only ELF BPF section scanner. Python 3 standard library only."""
import argparse, json, pathlib, struct, re, hashlib

def scan(p):
    b=p.read_bytes()
    if len(b)<64 or b[:4]!=b'\x7fELF' or b[4]!=2 or b[5] not in (1,2): return None
    e='<' if b[5]==1 else '>'
    if struct.unpack_from(e+'H',b,18)[0]!=247: return None
    shoff=struct.unpack_from(e+'Q',b,40)[0]
    entsize,count,names=struct.unpack_from(e+'HHH',b,58)
    if entsize<64 or not count or names>=count or shoff+entsize*count>len(b): raise ValueError('unsupported section table')
    sections=[struct.unpack_from(e+'IIQQQQIIQQ',b,shoff+i*entsize) for i in range(count)]
    n=sections[names]; st=b[n[4]:n[4]+n[5]]
    rows=[]; metadata=[]
    for sec in sections:
        name=st[sec[0]:].split(b'\0',1)[0].decode('utf8','replace')
        flags,off,size=sec[2],sec[4],sec[5]
        if name in ('maps','.maps','.BTF','.BTF.ext','license','version','bpfloader_min_ver','bpfloader_max_ver'): metadata.append({'name':name,'bytes':size})
        if not flags&4 or sec[1]!=1 or not size: continue
        if size%8 or off+size>len(b): raise ValueError('invalid instruction section '+name)
        calls=set(); jmp32=0; pseudo=0; index=0
        while index<size:
            code,regs,delta,imm=struct.unpack_from(e+'BBhi',b,off+index)
            src=(regs>>4) if e=='<' else (regs&15)
            if code==0x85:
                if src==0: calls.add(imm)
                else: pseudo+=1
            if code&7==6: jmp32+=1
            index+=16 if code==0x18 else 8
        rows.append({'section':name,'helper_ids':sorted(calls),'jmp32_count':jmp32,'pseudo_calls':pseudo})
    return {'sha256':hashlib.sha256(b).hexdigest(),'sections':rows,'metadata_sections':metadata}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('root',type=pathlib.Path); ap.add_argument('--output',type=pathlib.Path,default=pathlib.Path('donor-bpf-objects.json')); a=ap.parse_args()
    if not a.root.is_dir(): ap.error('Provide extracted donor system/APEX directory')
    objects=[]; errors=[]; containers=[]
    for p in sorted(a.root.rglob('*')):
        if not p.is_file() or p.is_symlink(): continue
        rel=p.relative_to(a.root).as_posix()
        if p.suffix in ('.apex','.capex') and any(x in p.name.lower() for x in ('tethering','connectivity')): containers.append(rel)
        if p.suffix!='.o': continue
        try:
            row=scan(p)
            if row: objects.append({'path':rel,**row})
        except (ValueError, OSError, struct.error) as e: errors.append({'path':rel,'error':str(e)})
    report={'objects':objects,'errors':errors,'unextracted_connectivity_apex':containers,'note':'Static instruction evidence only. Optional sections may be skipped by loader; map definitions and helper availability require separate validation. No objects loaded or changed.'}
    a.output.write_text(json.dumps(report,indent=2)+'\n'); print(f'{len(objects)} BPF objects, {len(errors)} errors; {a.output}')
if __name__=='__main__': main()
