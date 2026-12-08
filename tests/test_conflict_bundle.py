import hashlib, json, pathlib, subprocess, sys, tempfile, unittest
R=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'scripts'))
from conflict_bundle import capture
class TestConflict(unittest.TestCase):
    def test_threeway_capture(self):
        with tempfile.TemporaryDirectory() as d:
            k=pathlib.Path(d)/'kernel';k.mkdir();out=pathlib.Path(d)/'report'
            def g(*args): return subprocess.check_output(['git','-C',str(k),*args])
            g('init','-q');g('config','user.email','test@example.invalid');g('config','user.name','test')
            rel='net/core/filter.c'; p=k/rel;p.parent.mkdir(parents=True);p.write_text('before\nbase\nafter\n');g('add','.');g('commit','-qm','base');base=g('rev-parse','HEAD').strip().decode()
            p.write_text('before\nincoming\nafter\n');g('add','.');g('commit','-qm','incoming');patch=g('diff','--binary','--full-index',base,'HEAD');g('checkout','-q','--detach',base)
            p.write_text('before\nsamsung\nafter\n');g('add','.');g('commit','-qm','Samsung');f=pathlib.Path(d)/'patch';f.write_bytes(patch)
            result=subprocess.run(['git','-C',str(k),'apply','--3way','--index',str(f)],capture_output=True)
            self.assertNotEqual(result.returncode,0)
            original=p.read_bytes();m=capture(k,out,[rel],patch,{'source':'test'})
            self.assertEqual(m['conflicts'],[rel]);self.assertEqual((out/'stage1'/rel).read_text(),'before\nbase\nafter\n');self.assertEqual((out/'stage2'/rel).read_text(),'before\nsamsung\nafter\n');self.assertEqual((out/'stage3'/rel).read_text(),'before\nincoming\nafter\n');self.assertEqual((out/'worktree'/rel).read_bytes(),original);self.assertEqual((out/'original'/rel).read_text(),'before\nsamsung\nafter\n');self.assertEqual(p.read_bytes(),original);self.assertEqual(m['patch_sha256'],hashlib.sha256(patch).hexdigest())
if __name__=='__main__': unittest.main()
