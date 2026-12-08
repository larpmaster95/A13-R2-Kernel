import unittest,tempfile,pathlib,os
from device_identity import adapted_product,change_product_tree
class DeviceIdentityTest(unittest.TestCase):
    def test_property(self):
        data=b'# product\r\nro.product.product.device=a14xm\r\nro.product.build.version.sdk=35\r\nro.product.build.fingerprint=unchanged\r\n'
        self.assertEqual(adapted_product(data,b'ro.product.vendor.device=a13x\n'),data.replace(b'=a14xm',b'=a13x'))
    def test_reject_wrong_vendor(self):
        with self.assertRaises(ValueError):adapted_product(b'ro.product.product.device=a14xm\n',b'ro.product.vendor.device=a14xm\n')
    def test_reject_duplicate(self):
        with self.assertRaises(ValueError):adapted_product(b'ro.product.product.device=a14xm\nro.product.product.device=a14xm\n',b'ro.product.vendor.device=a13x\n')
    def test_tree(self):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t);p=root/'product';v=root/'vendor';(p/'etc').mkdir(parents=True);v.mkdir();f=p/'etc/build.prop';f.write_bytes(b'ro.product.product.device=a14xm\n');(v/'build.prop').write_bytes(b'ro.product.vendor.device=a13x\n');os.chmod(f,0o644)
            r=change_product_tree(p,v);self.assertEqual(f.read_bytes(),b'ro.product.product.device=a13x\n');self.assertEqual(f.stat().st_mode&0o777,0o644);self.assertEqual(r['new'],'a13x')
if __name__=='__main__':unittest.main()
