#!/usr/bin/env python3
"""Compare v0.4 exports and inventory BPF source; no source or CRC edits."""
import argparse, pathlib, json, re, sys
from audit import symvers

def dump(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")

def source(a):
    k=pathlib.Path(a.kernel); out=pathlib.Path(a.output); out.mkdir(parents=True,exist_ok=True)
    groups={
        "ringbuf_map":["BPF_MAP_TYPE_RINGBUF","ringbuf_map_ops"],
        "ringbuf_output":["ringbuf_output","bpf_ringbuf_output","bpf_ringbuf_output_proto","BPF_FUNC_ringbuf_output"],
        "ringbuf_reserve":["ringbuf_reserve","bpf_ringbuf_reserve","bpf_ringbuf_reserve_proto","BPF_FUNC_ringbuf_reserve"],
        "ringbuf_submit":["ringbuf_submit","bpf_ringbuf_submit","bpf_ringbuf_submit_proto","BPF_FUNC_ringbuf_submit"],
        "ringbuf_discard":["ringbuf_discard","bpf_ringbuf_discard","bpf_ringbuf_discard_proto","BPF_FUNC_ringbuf_discard"],
        "ringbuf_query":["ringbuf_query","bpf_ringbuf_query","bpf_ringbuf_query_proto","BPF_FUNC_ringbuf_query"],
        "verifier_reference_tracking":["acquire_reference_state","release_reference","PTR_TO_MEM","MEM_ALLOC"],
        "helper_dispatch":["bpf_base_func_proto","bpf_get_func_proto"],
        "boot_time_clock":["ktime_get_boot_ns","ktime_get_boottime_ns"],
        "map_mmap":["bpf_map_mmap","map_mmap"],
    }
    paths=set()
    for rel in ("kernel/bpf","net/core","include/linux/bpf.h","include/linux/bpf_types.h","include/linux/bpf_verifier.h","include/uapi/linux/bpf.h","tools/include/uapi/linux/bpf.h","tools/testing/selftests/bpf"):
        p=k/rel
        if p.is_file(): paths.add(p)
        elif p.is_dir(): paths.update(x for x in p.rglob("*") if x.is_file() and x.suffix in (".c",".h"))
    patterns={name:re.compile(r"\b(?:"+"|".join(map(re.escape, terms))+r")\b") for name,terms in groups.items()}
    hits={name:[] for name in groups}
    for p in sorted(paths):
        for n,line in enumerate(p.read_text(errors="replace").splitlines(),1):
            for name,pat in patterns.items():
                if pat.search(line): hits[name].append({"file":str(p.relative_to(k)),"line":n,"text":line.strip()})
    report={"files_scanned":len(paths),"groups":{name:{"matches":len(v),"locations":v[:100]} for name,v in hits.items()},"note":"Text matches are an inventory, not evidence of runtime helper availability or absence. Registration, implementation, verifier behavior and program type must be checked separately."}
    dump(out/"bpf-source-inventory.json",report)
    for rel in ("include/uapi/linux/bpf.h","include/linux/bpf.h","include/linux/bpf_verifier.h","include/linux/bpf_types.h","kernel/bpf/Makefile","kernel/bpf/Kconfig","kernel/bpf/syscall.c","kernel/bpf/verifier.c","kernel/bpf/helpers.c","kernel/bpf/core.c","kernel/bpf/ringbuf.c","net/core/filter.c"):
        p=k/rel
        if p.is_file():
            target=out/"bpf-source"/rel; target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(p.read_bytes())
    return 0

def compare(a):
    before=symvers(a.before); after=symvers(a.after); out=pathlib.Path(a.output)
    abi=json.loads(pathlib.Path(a.abi).read_text())
    changed=[{"symbol":k,"v04":before[k],"v05":after[k]} for k in sorted(before.keys()&after.keys()) if before[k]!=after[k]]
    removed=sorted(before.keys()-after.keys()); added=sorted(after.keys()-before.keys())
    counts=abi["current"]["counts"]
    verified=counts.get("kernel_match",0)+counts.get("external_match",0)
    passed=abi["release_matches"] and verified==abi["current"]["references"]==1085 and not (changed or removed or added)
    report={"v04_exports":len(before),"v05_exports":len(after),"changed":changed,"removed":removed,"added":added,"release_matches":abi["release_matches"],"verified_references":verified,"static_gate_passed":passed,"note":"Release alignment is a controlled build setting, not evidence of Samsung build identity, runtime compatibility or trust."}
    dump(out/"v04-regression.json",report)
    print("v0.4 export regression:",len(changed),"changed,",len(removed),"removed,",len(added),"added; static gate:",passed)
    return 0 if passed else 2

if __name__=="__main__":
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest="mode",required=True)
    s=sub.add_parser("source");s.add_argument("--kernel",required=True);s.add_argument("--output",required=True);s.set_defaults(run=source)
    c=sub.add_parser("compare")
    for name in ("before","after","abi","output"): c.add_argument("--"+name,required=True)
    c.set_defaults(run=compare)
    a=p.parse_args();sys.exit(a.run(a))
