import os,shutil,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASH='C:/Program Files/Git/bin/bash.exe' if os.name=='nt' else shutil.which('bash')
@unittest.skipUnless(BASH,'Bash required')
class OfferTests(unittest.TestCase):
 def run_offer(self,answer,status=0,installed=True):
  with tempfile.TemporaryDirectory() as temp:
   folder=Path(temp);shutil.copyfile(ROOT/'offer-bhttp2.sh',folder/'offer-bhttp2.sh')
   (folder/'bhttp2-manage.sh').write_text('echo V2_INSTALL_CALLED\nexit '+str(status)+'\n')
   if installed:(folder/'bhttp.env').write_text('BHTTP_ENGINE=crisdev\n')
   env=dict(os.environ,V6_STATE_DIR=str(folder).replace('\\','/'))
   result=subprocess.run([BASH,'./offer-bhttp2.sh'],input=answer.encode(),cwd=folder,env=env,capture_output=True)
   self.assertEqual(result.returncode,0,result.stderr);return (result.stdout+result.stderr).decode()
 def test_skip_blank_eof_and_uninstalled_do_not_install(self):
  for answer in ('n\n','\n','','invalid\n'):self.assertNotIn('V2_INSTALL_CALLED',self.run_offer(answer))
  self.assertNotIn('V2_INSTALL_CALLED',self.run_offer('y\n',installed=False))
 def test_yes_calls_install_and_failure_is_optional(self):
  self.assertIn('V2_INSTALL_CALLED',self.run_offer('y\n'))
  self.assertIn('did not complete',self.run_offer('yes\n',1))
 def test_fresh_offer_after_core_validation(self):
  source=(ROOT/'install-frimps.sh').read_text();self.assertGreater(source.index('bash "$script_dir/offer-bhttp2.sh"'),source.index('services failed to start:'))
if __name__=='__main__':unittest.main()
