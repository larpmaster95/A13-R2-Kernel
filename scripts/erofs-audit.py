#!/usr/bin/env python3
import argparse, json, pathlib, re, sys
from audit import config, diff, symvers
p=argparse.ArgumentParser(); p.add_argument('mode',choices=['config','abi']); p.add_argument('--root',required=True); p.add_argument('--results',required=True); p.add_argument('--actual'); p.add_argument('--label',default='generated'); a=p.parse_args()
r=pathlib.Path(a.root); o=pathlib.Path(a.results)
if a.mode=='config':
    old=config(r/'reference/stock.config'); new=config(a.actual); changes=diff(old,new)
    unexpected=[v for v in changes if not v['key'].startswith('CONFIG_EROFS_')]
    passed=new.get('CONFIG_EROFS_FS')=='y' and not unexpected
    report={'changes':changes,'unexpected_changes':unexpected,'erofs_enabled':new.get('CONFIG_EROFS_FS')=='y','static_gate_passed':passed}
    path=o/(a.label+'-erofs-config.json')
else:
    old=symvers(r/'reference/v05.Module.symvers'); new=symvers(o/'Module.symvers'); abi=json.loads((o/'abi-summary.json').read_text()); counts=abi['current']['counts']; verified=counts.get('kernel_match',0)+counts.get('external_match',0)
    changed=[{'symbol':k,'before':old[k],'after':new[k]} for k in sorted(old.keys()&new.keys()) if old[k]!=new[k]]; removed=sorted(old.keys()-new.keys()); added=sorted(new.keys()-old.keys())
    passed=not(changed or removed) and abi['release_matches'] and verified==abi['current']['references']==1085
    report={'changed':changed,'removed':removed,'added':added,'verified_references':verified,'release_matches':abi['release_matches'],'static_gate_passed':passed,'note':'Static checks only; no runtime or signing validation.'}; path=o/'erofs-export-regression.json'
path.write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report,indent=2)); sys.exit(0 if passed else 2)
