#!/usr/bin/env python3
"""Inspect an already extracted donor system/APEX tree. Never modifies input."""
import argparse,hashlib,json,pathlib,re,struct,zipfile
p=argparse.ArgumentParser();p.add_argument('root',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,default=pathlib.Path('donor-bpf.json'));a=p.parse_args()
if not a.root.is_dir():p.error('Provide an extracted system or tethering APEX directory')
names={'bpfloader','netbpfload','libbpf.so','libbpf_android.so','libnetd_updatable.so','netd'}; rows=[]; apex=[]; rc=[]
for f in a.root.rglob('*'):
 if not f.is_file() or f.is_symlink():continue
 rel=str(f.relative_to(a.root))
 if f.suffix in ('.apex','.capex') and ('tethering' in f.name or 'connectivity' in f.name):
  try:
   with zipfile.ZipFile(f) as z: apex.append({'path':rel,'entries':z.namelist(),'note':'Extract payload separately for ELF inspection'})
  except zipfile.BadZipFile:apex.append({'path':rel,'error':'not a readable ZIP container'})
 elif f.name in names:
  b=f.read_bytes(); elf=len(b)>20 and b[:4]==b'\x7fELF'; strings=[s.decode('ascii','replace') for s in re.findall(rb'[ -~]{6,}',b) if re.search(rb'kernel (?:version|4\.19|5\.[0-9]+)|requires kernel|bpf.progs_loaded|bpfloader|netbpfload|BPF_MAP_TYPE_RINGBUF',s,re.I)]
  rows.append({'path':rel,'sha256':hashlib.sha256(b).hexdigest(),'elf_class':b[4] if elf else None,'machine':int.from_bytes(b[18:20],'little' if b[5]==1 else 'big') if elf else None,'strings':strings[:100]})
 elif f.suffix=='.rc':
  lines=[line.strip() for line in f.read_text(errors='replace').splitlines() if re.search(r'bpfloader|netbpfload|bpf\.progs_loaded',line,re.I)]
  if lines:rc.append({'path':rel,'lines':lines})
a.output.write_text(json.dumps({'binaries':rows,'apex_containers':apex,'init_matches':rc,'note':'Strings do not prove executed code path. No binaries or APEX files were modified.'},indent=2)+'\n');print(a.output)
