import os,shutil,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASH='C:/Program Files/Git/bin/bash.exe' if os.name=='nt' else shutil.which('bash')
@unittest.skipUnless(BASH,'Bash required')
class DefaultBhttpTests(unittest.TestCase):
 def run_setup(self,status=0,installed=True):
  with tempfile.TemporaryDirectory() as temp:
   folder=Path(temp);shutil.copyfile(ROOT/'offer-bhttp2.sh',folder/'offer-bhttp2.sh')
   (folder/'bhttp2-manage.sh').write_text('printf "V2_CALL %s\\n" "$*"\nexit '+str(status)+'\n')
   if installed:(folder/'bhttp.env').write_text('BHTTP_ENGINE=crisdev\n')
   env=dict(os.environ,V6_STATE_DIR=str(folder).replace('\\','/'))
   return subprocess.run([BASH,'./offer-bhttp2.sh'],input=b'',cwd=folder,env=env,capture_output=True)
 def test_automatic_install_and_audit_without_prompt(self):
  result=self.run_setup();self.assertEqual(result.returncode,0,result.stderr)
  self.assertIn(b'V2_CALL install',result.stdout);self.assertIn(b'V2_CALL audit',result.stdout)
 def test_failure_or_missing_v1_is_not_success(self):
  self.assertNotEqual(self.run_setup(status=1).returncode,0)
  self.assertNotEqual(self.run_setup(installed=False).returncode,0)
 def test_fresh_setup_before_completion(self):
  source=(ROOT/'install-frimps.sh').read_text(encoding='utf-8')
  self.assertLess(source.index('bash "$script_dir/offer-bhttp2.sh"'),source.index('services failed to start:'))
  self.assertIn('frimps-bhttp2 frimps-bhttp-mux',source)
  self.assertIn('$(fresh_transport_units)',source)
if __name__=='__main__':unittest.main()
