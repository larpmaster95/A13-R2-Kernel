"""Capture an exact source integration failure without modifying the working tree."""
import hashlib
import json
import pathlib
import subprocess


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args])


def sha(data):
    return hashlib.sha256(data).hexdigest()


def capture(root, output, paths, proposed, report):
    root, output = pathlib.Path(root), pathlib.Path(output)
    output.mkdir(parents=True, exist_ok=True)
    # NUL-delimited records preserve paths exactly. Stage 1 is the patch base,
    # stage 2 is Samsung, stage 3 is incoming.
    stages = {}
    for record in git(root, 'ls-files', '-u', '-z').split(b'\0'):
        if not record:
            continue
        meta, path = record.split(b'\t', 1)
        mode, oid, stage = meta.decode('ascii').split()
        stages.setdefault(path.decode('utf-8'), {})[stage] = (mode, oid)
    manifest = {'schema': 1, 'source': report.get('source'),
                'base_commit': report.get('base_commit'), 'tip_commit': report.get('tip_commit'),
                'patch_sha256': sha(proposed), 'files': {}, 'conflicts': sorted(stages)}
    (output/'proposed.patch').write_bytes(proposed)
    (output/'git-status.txt').write_bytes(git(root, 'status', '--short', '--untracked-files=no'))
    (output/'unmerged-index.txt').write_bytes(git(root, 'ls-files', '-u'))
    for path in sorted(set(paths) | set(stages)):
        p = pathlib.PurePosixPath(path)
        if p.is_absolute() or '..' in p.parts:
            raise ValueError('Unsafe source path: '+path)
        entry = {'stages': {}, 'original': None, 'worktree': None}
        for stage, (mode, oid) in stages.get(path, {}).items():
            data = git(root, 'cat-file', 'blob', oid)
            dst = output / ('stage'+stage) / path
            dst.parent.mkdir(parents=True, exist_ok=True); dst.write_bytes(data)
            entry['stages'][stage] = {'mode': mode, 'git_oid': oid, 'sha256': sha(data)}
        original = subprocess.run(['git','-C',str(root),'show','HEAD:'+path],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        if original.returncode == 0:
            dst=output/'original'/path;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(original.stdout)
            entry['original']=sha(original.stdout)
        src = root/path
        if src.is_file() and not src.is_symlink():
            data=src.read_bytes();dst=output/'worktree'/path;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(data)
            entry['worktree']=sha(data)
        manifest['files'][path]=entry
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest
