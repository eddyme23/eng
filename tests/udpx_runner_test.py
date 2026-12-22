import importlib.util,os,subprocess,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class Runner(unittest.TestCase):
 def test_deployed_old_helper_signature_and_real_subprocess(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp)
   (root/'udpx-manage.py').write_bytes((ROOT/'udpx-manage.py').read_bytes())
   # Actual deployed helper, including old run(*args,check,timeout) signature.
   (root/'fastdns-manage.py').write_bytes((ROOT/'fastdns-manage.py').read_bytes())
   spec=importlib.util.spec_from_file_location('old_dependency_manager',root/'udpx-manage.py')
   m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
   import inspect
   self.assertNotIn('env',inspect.signature(m.checks.run).parameters)
   helper=root/'routing-check.py'
   helper.write_text("import os,sys;from pathlib import Path;assert os.environ['V6_PUBLIC_INTERFACE']=='fixture0';Path(os.environ['V6_STATE_DIR'],sys.argv[1]).write_text('passed')")
   env=dict(os.environ,V6_STATE_DIR=str(root),V6_PUBLIC_INTERFACE='fixture0')
   for action in ('check','apply'):
    m.run(sys.executable,helper,action,env=env)
    self.assertEqual((root/action).read_text(),'passed')
   result=m.run(sys.executable,'-c','raise SystemExit(7)',check=False)
   self.assertEqual(result.returncode,7)
   with self.assertRaises(subprocess.CalledProcessError):m.run(sys.executable,'-c','raise SystemExit(7)')
   with self.assertRaises(subprocess.TimeoutExpired):m.run(sys.executable,'-c','import time;time.sleep(2)',timeout=.05)
if __name__=='__main__':unittest.main()
