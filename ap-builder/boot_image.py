#!/usr/bin/env python3
"""Unrooted Android boot v2 image parser and repacker reused from the Alpha64 work."""
import hashlib, struct

def check(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def align(n,a): return (n+a-1)//a*a
def parse_boot(b):
    check(b[:8]==b'ANDROID!' and len(b)>=2048,'Not Android boot')
    k,_,r,_,s,_,_,p,v,_=struct.unpack_from('<10I',b,8)
    check(p==2048 and v==2 and s==0,'Unexpected boot format')
    rec,off,hs,dtbs,addr=struct.unpack_from('<IQIIQ',b,1632)
    check(rec==0 and off==0 and hs==1660,'Unexpected recovery DTBO/header')
    ko=p; ro=ko+align(k,p); do=ro+align(r,p); end=do+align(dtbs,p)
    check(end<=len(b) and not any(b[end:]),'Unexpected trailing data (AVB footer or other trailer)')
    parts=(b[ko:ko+k],b[ro:ro+r],b[do:do+dtbs]); check(bootid(parts)==b[576:596],'Boot header SHA-1 mismatch')
    return b[:p],parts,p

def bootid(parts):
    h=hashlib.sha1()
    for x in (parts[0],parts[1],b'',b'',parts[2]):
        h.update(x); h.update(struct.pack('<I',len(x)))
    return h.digest()
def repack(header,parts,p,minimum):
    h=bytearray(header); struct.pack_into('<I',h,8,len(parts[0])); struct.pack_into('<I',h,16,len(parts[1])); h[576:608]=bootid(parts).ljust(32,b'\0')
    b=bytes(h)+b''.join(x.ljust(align(len(x),p),b'\0') for x in parts)
    return b.ljust(minimum,b'\0')

