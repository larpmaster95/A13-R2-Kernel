#!/usr/bin/env python3
"""Read-only build diagnostics; never changes configuration or ELF CRCs."""
import argparse, collections, csv, json, pathlib, sys

def config(path):
    out={}
    for line in pathlib.Path(path).read_text().splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            k,v=line.split('=',1);out[k]=v
        elif line.startswith('# CONFIG_') and line.endswith(' is not set'):
            out[line.split()[1]]='n'
    return out

def diff(stock, actual):
    return [{'key':k,'stock':stock.get(k),'actual':actual.get(k)} for k in sorted(stock.keys()|actual.keys()) if stock.get(k)!=actual.get(k)]

def config_audit(args):
    s=config(args.stock); a=config(args.actual); old=config(args.previous)
    rows=diff(s,a); oldrows=diff(s,old)
    report={'stock_count':len(s),'actual_count':len(a),'v03_differences':len(oldrows),'current_differences':len(rows),'differences':rows}
    pathlib.Path(args.output).write_text(json.dumps(report,indent=2)+'\n')
    print(f'Config differences: v0.3={len(oldrows)}, current={len(rows)}')
    for r in rows: print(r['key'],r['stock'],'->',r['actual'])
    if args.strict and rows:
        print('STOP: generated config does not match stock. Inspect source audit and config report. No automatic override.',file=sys.stderr);return 2
    return 0

def symvers(path):
    out={}
    for l in pathlib.Path(path).read_text().splitlines():
        a=l.split()
        if len(a)<3: continue
        val={'crc':f'0x{int(a[0],16)&0xffffffff:08x}','provider':a[2]}
        if a[1] in out and out[a[1]]!=val: raise ValueError('Ambiguous export: '+a[1])
        out[a[1]]=val
    if not out: raise ValueError('Empty Module.symvers')
    return out

def compare(ref, symbols):
    rows=[]
    for mod, info in sorted(ref['modules'].items()):
        for sym, expected in sorted(info['versions'].items()):
            actual=None; provider=None
            external=[(name,m['export_crcs'].get(sym)) for name,m in ref['modules'].items() if name!=mod and sym in m['exports']]
            if sym in symbols:
                actual=symbols[sym]['crc'];provider=symbols[sym]['provider']
                status='kernel_match' if actual==expected else 'kernel_mismatch'
                if external: status='provider_conflict'
            elif len(external)==1:
                provider,actual=external[0]
                status='external_unverified' if actual is None else ('external_match' if actual==expected else 'external_mismatch')
            elif external: status='provider_conflict';provider=','.join(n for n,c in external)
            else: status='missing'
            rows.append({'module':mod,'symbol':sym,'expected':expected,'actual':actual,'provider':provider,'status':status})
    return rows

def summary(rows):
    return {'references':len(rows),'counts':dict(collections.Counter(r['status'] for r in rows)),'unique_kernel_mismatches':len({r['symbol'] for r in rows if r['status']=='kernel_mismatch'}),'module_layout':next((r['actual'] for r in rows if r['symbol']=='module_layout'),None)}

def abi_audit(args):
    ref=json.loads(pathlib.Path(args.reference).read_text());new=symvers(args.symvers); old=compare(ref,ref['v03_exports']); rows=compare(ref,new)
    before={(r['module'],r['symbol']):r for r in old}
    for r in rows: r['v03_status']=before[(r['module'],r['symbol'])]['status'];r['v03_crc']=before[(r['module'],r['symbol'])]['actual']
    release=pathlib.Path(args.release).read_text().strip() if args.release else None
    result={'firmware':ref['firmware'],'expected_release':ref['stock_release'],'generated_release':release,'release_matches':release==ref['stock_release'],'v03':summary(old),'current':summary(rows),'per_module':{m:summary([r for r in rows if r['module']==m]) for m in ref['modules']},'note':'CRC equality is not proof of ABI or runtime compatibility. No module loading, signing, security validation or boot test performed.'}
    out=pathlib.Path(args.output);out.mkdir(parents=True,exist_ok=True)
    (out/'abi-summary.json').write_text(json.dumps(result,indent=2)+'\n')
    with (out/'abi-symbols.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    print(json.dumps(result,indent=2));return 0

def main():
    p=argparse.ArgumentParser();s=p.add_subparsers(dest='mode',required=True)
    c=s.add_parser('config');c.add_argument('--stock',required=True);c.add_argument('--actual',required=True);c.add_argument('--previous',required=True);c.add_argument('--output',required=True);c.add_argument('--strict',action='store_true');c.set_defaults(func=config_audit)
    a=s.add_parser('abi');a.add_argument('--reference',required=True);a.add_argument('--symvers',required=True);a.add_argument('--release');a.add_argument('--output',required=True);a.set_defaults(func=abi_audit)
    args=p.parse_args();return args.func(args)
if __name__=='__main__': sys.exit(main())
