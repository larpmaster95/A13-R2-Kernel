#!/usr/bin/env python3
"""Check the actual kernel source for the additional Android 15 networking APIs.
Source matches are not proof of correct implementation. Never modifies loader or policy.
"""
import argparse, json, pathlib, re
p=argparse.ArgumentParser();p.add_argument('kernel',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
paths=['include/uapi/linux/bpf.h','kernel/bpf/syscall.c','kernel/bpf/cgroup.c','kernel/cgroup/cgroup.c','net/core/filter.c','kernel/bpf/verifier.c']
src={n:(a.kernel/n).read_text(errors='replace') for n in paths}
api=['BPF_PROG_QUERY','BPF_CGROUP_INET4_BIND','BPF_CGROUP_INET6_BIND','BPF_PROG_TYPE_CGROUP_SOCK_ADDR','BPF_CGROUP_INET4_CONNECT','BPF_CGROUP_INET6_CONNECT','BPF_CGROUP_UDP4_SENDMSG','BPF_CGROUP_UDP6_SENDMSG','BPF_CGROUP_UDP4_RECVMSG','BPF_CGROUP_UDP6_RECVMSG']
res={n:{'uapi_declared':bool(re.search(r'\b'+n+r'\b',src[paths[0]])),'implementation_mentions':[f for f in paths[1:] if re.search(r'\b'+n+r'\b',src[f])]} for n in api}
r={'status':'NOT RUNTIME VALIDATED','android15_loader_ready':False,'apis':res,'missing_uapi':[n for n,d in res.items() if not d['uapi_declared']], 'notes':['AOSP Android 15 NetBpfLoad.cpp and BpfHandler.cpp both check the kernel version.','Do not alter minimum kernel version, program attachment, or success properties based on this inventory.','Even all source matches would require runtime API and networking tests.']}
a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r,indent=2))
