#!/usr/bin/env python3
"""Verify extracted Gitiles subtree against its immutable Git tree object ID."""
import hashlib
import os
import stat
import sys
from pathlib import Path

EXPECTED = '79bce6d402353aaf552cc6654338a42e6703570c'

def object_hash(kind, data):
    return hashlib.sha1(kind + b' ' + str(len(data)).encode() + b'\0' + data).digest()

def file_hash(path, size):
    h = hashlib.sha1(b'blob ' + str(size).encode() + b'\0')
    with path.open('rb') as fp:
        for chunk in iter(lambda: fp.read(1024 * 1024), b''):
            h.update(chunk)
    return h.digest()

def tree_hash(path):
    entries = []
    for child in path.iterdir():
        name = os.fsencode(child.name)
        st = child.lstat()
        if stat.S_ISLNK(st.st_mode):
            mode, digest, order = b'120000', object_hash(b'blob', os.fsencode(os.readlink(child))), name
        elif stat.S_ISDIR(st.st_mode):
            digest, nonempty = tree_hash(child)
            if not nonempty:
                continue
            mode, order = b'40000', name + b'/'
        elif stat.S_ISREG(st.st_mode):
            mode = b'100755' if st.st_mode & stat.S_IXUSR else b'100644'
            digest, order = file_hash(child, st.st_size), name
        else:
            raise ValueError(f'Unexpected filesystem object: {child}')
        entries.append((order, mode + b' ' + name + b'\0' + digest))
    data = b''.join(entry for _, entry in sorted(entries))
    return object_hash(b'tree', data), bool(entries)

if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('Usage: verify-clang-tree.py EXTRACTED_CLANG_DIRECTORY')
    actual = tree_hash(Path(sys.argv[1]))[0].hex()
    print(f'Expected compiler Git tree: {EXPECTED}\nActual compiler Git tree:   {actual}')
    if actual != EXPECTED:
        sys.exit('STOP: Compiler source tree mismatch; no compiler executed.')
    print('Verified immutable compiler tree.')
