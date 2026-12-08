import io, json, pathlib, tarfile, tempfile, unittest, zipfile
from prepare_ap import *
from rebuild_super import verify_image
class Tests(unittest.TestCase):
    def test_capacity_real(self):
        ref=load(ROOT/'reference/donor-layout.json'); d=partition_map(ref['layout']); b=load(ROOT/'reference/alpha64-signing-report.json'); c=capacity({**{n:d[n]['bytes'] for n in DONOR},**{n:b['partitions'][n]['bytes'] for n in BASE}})
        self.assertFalse(c['fits']);self.assertEqual(c['remaining_bytes_after_reserve'],-1417674752)
    def test_capacity_fit(self):
        self.assertTrue(capacity(dict.fromkeys(NAMES,4096))['fits'])
    def test_capacity_invalid(self):
        with self.assertRaises(ValueError):capacity(dict.fromkeys(NAMES,1))
    def test_multi_partition_extraction(self):
        raw=bytearray(32768);raw[4096:8192]=b'a'*4096;raw[8192:12288]=b'b'*4096;raw[12288:16384]=b'c'*4096
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); buf=io.BytesIO()
            with tarfile.open(fileobj=buf,mode='w') as tar:
                entry=tarfile.TarInfo('super.img');entry.size=len(raw);tar.addfile(entry,io.BytesIO(raw))
            with zipfile.ZipFile(p/'ap.zip','w') as z:z.writestr('AP_TEST.tar.md5',buf.getvalue()+b'footer')
            parts=[{'name':'system','bytes':8192,'extents':[{'logical_offset':0,'physical_offset':12288,'bytes':4096},{'logical_offset':4096,'physical_offset':4096,'bytes':4096}]},{'name':'vendor','bytes':8192,'extents':[{'logical_offset':0,'physical_offset':8192,'bytes':4096},{'logical_offset':4096,'physical_offset':None,'bytes':4096}]}]
            result=extract_many(p/'ap.zip',parts,p/'out',None)
            self.assertEqual((p/'out/system.img').read_bytes(),b'c'*4096+b'a'*4096);self.assertEqual((p/'out/vendor.img').read_bytes(),b'b'*4096+b'\0'*4096);verify_image(p/'out/system.img',result['system'])
            with self.assertRaises(ValueError):verify_image(p/'out/system.img',result['vendor'])
    def test_overlap(self):
        parts=[{'name':n,'bytes':4096,'extents':[{'logical_offset':0,'physical_offset':4096,'bytes':4096}]} for n in ('system','product')]
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):extract_many(pathlib.Path(d)/'unused',parts,pathlib.Path(d)/'out',None)
    def test_kernel_gate(self):
        r=load(ROOT/'reference/v07-build.json');self.assertTrue(r['erofs-export-regression']['static_gate_passed']);self.assertFalse(r['v07-import']['boot_ready']);self.assertIn(131,r['v07-import']['not_implemented_helper_ids'])
if __name__=='__main__':unittest.main(verbosity=2)
