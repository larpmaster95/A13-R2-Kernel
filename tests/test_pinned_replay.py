import hashlib,json,pathlib,subprocess,sys,tempfile,unittest
R=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'scripts'))
from replay_v07 import replay,sha,oid
class ReplayTests(unittest.TestCase):
 def test_actual_bundle(self):
  b=R/'compatibility/v07-replay';m=json.loads((b/'manifest.json').read_text())
  self.assertEqual(sha((b/'snapshot.patch').read_bytes()),m['patch_sha256'])
  for n,v in m['resolutions'].items():self.assertEqual(sha((b/'resolved'/n).read_bytes()),v['sha256'])
 def test_deletion_and_wrong_base(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=pathlib.Path(tmp);k=root/'kernel';k.mkdir();b=root/'bundle';b.mkdir();o=root/'out';f=k/'file';f.write_bytes(b'Samsung\n');subprocess.run(['git','init','-q',str(k)],check=True)
   old=oid(b'base\n');patch=(f'diff --git a/file b/file\ndeleted file mode 100644\nindex {old}..'+40*'0'+'\n--- a/file\n+++ /dev/null\n@@ -1 +0,0 @@\n-base\n').encode()
   m={'patch_sha256':sha(patch),'originals':{'file':sha(f.read_bytes())},'resolutions':{}}
   (b/'manifest.json').write_text(json.dumps(m))
   a=replay(k,o,b,patch,['file']);self.assertEqual(a[0]['status'],'blocked_deletion');self.assertEqual(f.read_bytes(),b'Samsung\n')
   f.write_bytes(b'wrong\n')
   with self.assertRaisesRegex(RuntimeError,'input hash mismatch'):replay(k,o,b,patch,['file'])
if __name__=='__main__':unittest.main()
