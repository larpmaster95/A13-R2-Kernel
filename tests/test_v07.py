import sys, importlib.util, json, pathlib, subprocess, tempfile, unittest
R=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'scripts'))
def module(file):
    spec=importlib.util.spec_from_file_location(file,R/'scripts'/file)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
imp=module('import-v07.py'); loader=module('prepare-loader-v07.py')
donor=json.loads((R/'reference/donor-bpf-objects.json').read_text())
class Tests(unittest.TestCase):
    def test_donor(self):
        self.assertEqual(len(donor['objects']),32)
        self.assertTrue({130,131,132}.issubset(donor['helper_ids']))
    def test_old_tree_gate(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(imp.inspect(pathlib.Path(d),donor)['static_gate_passed'])
    def test_loader_transform(self):
        src='void f() {\n    if (isAtLeastV && !isAtLeastKernelVersion(4, 19, 0)) {\n        ALOGE("Android V requires kernel 4.19.");\n        return 1;\n    }\n}\n'
        result=loader.transform(src);self.assertIn('a13_v07::compatible()',result);self.assertIn('Android V requires kernel 4.19.',result);self.assertIn('#ifdef A13_V07_EXPERIMENTAL_LOADER',result)
        with self.assertRaises(ValueError):loader.transform('not source')
        with self.assertRaises(ValueError):loader.transform(result)
    def test_import_patch_and_failure_gate(self):
        with tempfile.TemporaryDirectory() as d:
            d=pathlib.Path(d);k=d/'kernel';k.mkdir();(k/'kernel/bpf').mkdir(parents=True);(k/'kernel/bpf/Makefile').write_text('old\n');patch=d/'a.patch'
            patch.write_text('diff --git a/kernel/bpf/Makefile b/kernel/bpf/Makefile\n--- a/kernel/bpf/Makefile\n+++ b/kernel/bpf/Makefile\n@@ -1 +1 @@\n-old\n+new\n')
            p=subprocess.run(['python3',str(R/'scripts/import-v07.py'),'--kernel',str(k),'--results',str(d/'out'),'--donor',str(R/'reference/donor-bpf-objects.json'),'--patch',str(patch)],capture_output=True,text=True)
            self.assertEqual(p.returncode,2,p.stderr);self.assertEqual((k/'kernel/bpf/Makefile').read_text(),'new\n');self.assertIn('Incomplete BPF',json.loads((d/'out/v07-import.json').read_text())['error'])
    def test_scope_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            d=pathlib.Path(d);k=d/'kernel';k.mkdir();patch=d/'a.patch';patch.write_text('diff --git a/security/selinux/hooks.c b/security/selinux/hooks.c\n--- a/security/selinux/hooks.c\n+++ b/security/selinux/hooks.c\n@@ -1 +1 @@\n-old\n+new\n')
            p=subprocess.run(['python3',str(R/'scripts/import-v07.py'),'--kernel',str(k),'--results',str(d/'out'),'--donor',str(R/'reference/donor-bpf-objects.json'),'--patch',str(patch)],capture_output=True,text=True)
            self.assertEqual(p.returncode,2);self.assertIn('Out-of-scope',json.loads((d/'out/v07-import.json').read_text())['error'])
if __name__=='__main__':unittest.main()
