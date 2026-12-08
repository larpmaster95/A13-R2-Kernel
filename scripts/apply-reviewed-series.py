#!/usr/bin/env python3
"""Apply explicit reviewed patches to a disposable source tree, no fuzz or implicit downloads."""
import argparse,hashlib,json,pathlib,subprocess
p=argparse.ArgumentParser();p.add_argument('kernel',type=pathlib.Path);p.add_argument('series',type=pathlib.Path);p.add_argument('report',type=pathlib.Path);a=p.parse_args()
rows=json.loads(a.series.read_text()); assert isinstance(rows,list) and rows,'Empty patch series is not a backport'
for row in rows:
 name=row['file']; assert pathlib.Path(name).name==name and name.endswith('.patch'),'Invalid patch name'
 f=(a.series.parent/name).resolve(); assert f.parent==a.series.parent.resolve(); assert hashlib.sha256(f.read_bytes()).hexdigest()==row['sha256'],'Patch hash mismatch'
 assert row.get('upstream'),'Missing upstream provenance'
 subprocess.run(['git','apply','--check',str(f)],cwd=a.kernel,check=True)
 subprocess.run(['git','apply',str(f)],cwd=a.kernel,check=True)
a.report.write_text(json.dumps(rows,indent=2)+'\n')
