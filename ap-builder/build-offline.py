#!/usr/bin/env python3
"""One-command offline preparation + legacy EROFS rebuild; no flashable output."""
import argparse,os,pathlib,subprocess,sys
p=argparse.ArgumentParser(description=__doc__);p.add_argument('donor');p.add_argument('base');p.add_argument('--lz4');p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--adapt-device-identity',action='store_true');p.add_argument('--assemble',action='store_true');a=p.parse_args()
if not sys.platform.startswith('linux') or os.geteuid()!=0:p.error('Use a Linux or WSL2 host with root for offline read-only loop mounts')
root=pathlib.Path(__file__).resolve().parent;out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
cmd=[sys.executable,str(root/'prepare_ap.py'),a.donor,'--base-ap',a.base,'--extract','--out',str(out/'inputs')]
if a.lz4:cmd+=['--lz4',a.lz4]
subprocess.run(cmd,check=True)
cmd=[sys.executable,str(root/'rebuild_super.py'),str(out/'inputs'),'--out',str(out/'rebuilt')]
if a.adapt_device_identity:cmd+=['--adapt-device-identity']
if a.assemble:cmd+=['--assemble']
subprocess.run(cmd,check=True)
print('OFFLINE ONLY. No Odin AP generated. See prepare-report.json and rebuild-report.json.')
