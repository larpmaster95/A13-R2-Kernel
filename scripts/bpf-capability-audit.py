#!/usr/bin/env python3
"""Static capability inventory; not a proof of compatibility."""
import argparse,json,pathlib,re
p=argparse.ArgumentParser();p.add_argument('kernel',type=pathlib.Path);p.add_argument('out',type=pathlib.Path);a=p.parse_args()
checks={
 'ringbuf': [('include/uapi/linux/bpf.h','BPF_MAP_TYPE_RINGBUF'),('kernel/bpf/ringbuf.c','ringbuf_map_ops'),('kernel/bpf/syscall.c','BPF_MAP_TYPE_RINGBUF')],
 'mmapable_array':[('include/uapi/linux/bpf.h','BPF_F_MMAPABLE'),('kernel/bpf/arraymap.c','array_map_mmap')],
 'boottime_helper':[('include/uapi/linux/bpf.h','ktime_get_boot_ns'),('kernel/bpf/helpers.c','bpf_ktime_get_boot_ns')],
 'jmp32':[('include/uapi/linux/bpf.h','BPF_JMP32'),('kernel/bpf/verifier.c','BPF_JMP32'),('arch/arm64/net/bpf_jit_comp.c','BPF_JMP32')],
 'cgroup_device':[('include/uapi/linux/bpf.h','BPF_CGROUP_DEVICE'),('kernel/bpf/cgroup.c','BPF_CGROUP_DEVICE')],
 'btf':[('include/uapi/linux/bpf.h','BPF_BTF_LOAD'),('kernel/bpf/btf.c','btf_parse')],
}
report={}
for feature,items in checks.items():
 rows=[]
 for rel,token in items:
  f=a.kernel/rel; text=f.read_text(errors='replace') if f.is_file() else ''
  lines=[n for n,line in enumerate(text.splitlines(),1) if re.search(r'\b'+re.escape(token)+r'\b',line)]
  rows.append(dict(path=rel,token=token,file_present=f.is_file(),lines=lines[:30]))
 report[feature]=rows
out={'features':report,'note':'Text evidence only; missing exact spelling does not prove absence. Registration, verifier and runtime must be checked. No code changed.'}
a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
