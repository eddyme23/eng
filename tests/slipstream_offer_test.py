import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
BASH='C:/Program Files/Git/bin/bash.exe' if os.name=='nt' else shutil.which('bash')
@unittest.skipUnless(BASH,'Bash required')
class DefaultSlipstreamTest(unittest.TestCase):
 def setup_service(self,answer='',domain='',status=0,existing=''):
  with tempfile.TemporaryDirectory() as temp:
   folder=Path(temp)
   for name in ('offer-slipstream.sh','slipstream-install.py','slipstream-test.py'):shutil.copyfile(ROOT/name,folder/name)
   (folder/'slipstream-install.sh').write_text('printf "SLIP_INSTALL %s\\n" "$*"\nexit '+str(status)+'\n')
   (folder/'dns-dispatch.sh').write_text('echo DISPATCH_AUDIT\n')
   (folder/'bin').mkdir();interpreter=folder/'bin/python3'
   interpreter.write_text('#!/usr/bin/env bash\nexec "$SLIP_TEST_PY" "$@"\n');interpreter.chmod(0o755)
   if existing:(folder/'dns-dispatch-state.json').write_text(__import__('json').dumps({'slipDomain':existing}))
   env=dict(os.environ,SLIP_TEST_PY=sys.executable.replace('\\','/'),V6_STATE_DIR=str(folder).replace('\\','/'),V6_SLIPSTREAM_DOMAIN='')
   env['PATH']=str(folder/'bin')+os.pathsep+env.get('PATH','')
   return subprocess.run([BASH,'./offer-slipstream.sh','fr.example.com','ns-fr.example.com',domain],input=answer.encode(),cwd=folder,env=env,capture_output=True,timeout=20)
 def test_domain_prompt_blank_uses_suggested_domain(self):
  result=self.setup_service('\n');self.assertEqual(result.returncode,0,result.stderr)
  self.assertIn(b'--domain slip-fr.example.com',result.stdout);self.assertIn(b'DISPATCH_AUDIT',result.stdout)
 def test_explicit_domain_needs_no_stdin(self):
  result=self.setup_service(domain='slip.example.com');self.assertEqual(result.returncode,0,result.stderr)
  self.assertIn(b'--slowdns-domain ns-fr.example.com',result.stdout)
 def test_eof_zero_and_install_failure_are_not_success(self):
  for result in [self.setup_service(),self.setup_service('0\n'),self.setup_service(domain='slip.example.com',status=1)]:
   self.assertNotEqual(result.returncode,0);self.assertNotIn(b'active and enabled',result.stdout)
 def test_overlap_reprompts(self):
  result=self.setup_service('ns-fr.example.com\nslip.example.com\n')
  self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'--domain slip.example.com',result.stdout)
 def test_existing_domain_preserved_and_conflict_refused(self):
  result=self.setup_service(existing='old.example.com');self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'--domain old.example.com',result.stdout)
  result=self.setup_service(domain='new.example.com',existing='old.example.com');self.assertNotEqual(result.returncode,0);self.assertNotIn(b'SLIP_INSTALL',result.stdout)
 def test_fresh_setup_before_validation(self):
  source=(ROOT/'install-frimps.sh').read_text(encoding='utf-8')
  self.assertLess(source.index('\nfresh_transport_apply'),source.index('services failed to start:'))
  self.assertIn('bash "$script_dir/offer-slipstream.sh"',(ROOT/'fresh-transport-options.sh').read_text())
  self.assertIn('Slipstream nameserver (separate from SlowDNS)',source)
if __name__=='__main__':unittest.main()
