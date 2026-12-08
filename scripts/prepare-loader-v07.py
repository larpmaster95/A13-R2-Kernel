#!/usr/bin/env python3
"""Generate a source-only AOSP loader experiment, without changing donor binaries."""
import argparse, difflib, pathlib, re, shutil, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
BLOCK=re.compile(r'(?m)^([ \t]*)if \(isAtLeastV && !isAtLeastKernelVersion\(4, 19, 0\)\) \{\n[ \t]*ALOGE\("Android V requires kernel 4\.19\."\);\n[ \t]*return 1;\n[ \t]*\}')
def transform(src):
    if len(list(BLOCK.finditer(src)))!=1: raise ValueError('Expected exact Android 15 minimum-kernel check once')
    if 'a13_ringbuf_gate.h' in src: raise ValueError('Already patched')
    def replace(m):
        i=m.group(1)
        return '\n'.join([i+'if (isAtLeastV && !isAtLeastKernelVersion(4, 19, 0)) {',
           '#ifdef A13_V07_EXPERIMENTAL_LOADER',i+'    if (!a13_v07::compatible()) {',
           i+'        ALOGE("A13 experimental BPF compatibility test failed.");',i+'        return 1;',i+'    }',
           i+'    ALOGW("A13 experimental BPF probe passed; normal object loading still required.");',
           '#else',i+'    ALOGE("Android V requires kernel 4.19.");',i+'    return 1;','#endif',i+'}'])
    return '#ifdef A13_V07_EXPERIMENTAL_LOADER\n#include "a13_ringbuf_gate.h"\n#endif\n'+BLOCK.sub(replace,src)
def main():
    p=argparse.ArgumentParser();p.add_argument('source',type=pathlib.Path,help='Path to AOSP NetBpfLoad.cpp');p.add_argument('output',type=pathlib.Path);a=p.parse_args()
    try:
        original=a.source.read_text(); changed=transform(original)
        a.output.mkdir(parents=True,exist_ok=True)
        (a.output/'NetBpfLoad.cpp').write_text(changed)
        shutil.copyfile(ROOT/'compatibility/a13_ringbuf_gate.h',a.output/'a13_ringbuf_gate.h')
        (a.output/'netbpfload.diff').write_text(''.join(difflib.unified_diff(original.splitlines(True),changed.splitlines(True),'a/NetBpfLoad.cpp','b/NetBpfLoad.cpp')))
        print('Experimental source generated. AOSP build and matching APEX integration are NOT performed.')
    except (ValueError,OSError) as e: print(e,file=sys.stderr);return 2
    return 0
if __name__=='__main__':sys.exit(main())
