#!/usr/bin/env python3
"""Narrow offline Samsung product identity adaptation; never alter SDK or fingerprints."""
import hashlib, pathlib, re, stat

def single_value(data,key):
    prefix=key.encode()+b'='
    matches=[r[len(prefix):] for r in data.splitlines() if r.startswith(prefix)]
    if len(matches)!=1:raise ValueError('Missing or ambiguous property: '+key)
    return matches[0]

def adapted_product(data,vendor):
    # Alpha64 vendor is verified by the calling builder against its original hash.
    if single_value(vendor,'ro.product.vendor.device')!=b'a13x':raise ValueError('Unexpected A13 vendor device identity')
    key='ro.product.product.device'
    if single_value(data,key)!=b'a14xm':raise ValueError('Unexpected A14 product device identity')
    # Preserve line ending, comments, build fingerprints, version, and all other properties.
    pattern=rb'(?m)^ro\.product\.product\.device=a14xm(?=\r?$)'
    new,n=re.subn(pattern,b'ro.product.product.device=a13x',data)
    if n!=1:raise ValueError('Unexpected property format')
    return new

def change_product_tree(tree,vendor):
    tree=pathlib.Path(tree); vendor=pathlib.Path(vendor)
    path=tree/'etc/build.prop'; vp=vendor/'build.prop'
    for p in (path,vp):
        if p.is_symlink() or not stat.S_ISREG(p.lstat().st_mode) or p.resolve()!=p.absolute():raise ValueError('Unexpected property file path: '+str(p))
    if path.stat().st_nlink!=1:raise ValueError('Unexpected shared property inode')
    before=path.read_bytes();after=adapted_product(before,vp.read_bytes())
    with path.open('wb') as f:f.write(after)
    return {'path':'etc/build.prop','old_sha256':hashlib.sha256(before).hexdigest(),'sha256':hashlib.sha256(after).hexdigest(),'size':len(after),'property':'ro.product.product.device','old':'a14xm','new':'a13x'}
