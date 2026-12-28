import argparse,contextlib,hashlib,importlib.util,io,json
from pathlib import Path
import subprocess,tempfile,types,unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('manager',ROOT/'bhttp2-manage.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
LINE='ExecStart=/opt/frimps-bhttp/bhttp-server --listen 0.0.0.0:90,0.0.0.0:8180,0.0.0.0:8081 --target 127.0.0.1:22 --session-timeout 180s\n'

class ManagementTests(unittest.TestCase):
 def test_persistence_retries_only_temporary_missing_ssh_banner(self):
  probe=m.module(ROOT/'bhttp2/probe.py')
  address=('127.0.0.1',19092)
  with patch.object(probe,'check_persistence_once',side_effect=[probe.SSHBannerUnavailable('missing banner'), {'rawSSHBanner':True}]) as check,patch.object(probe.time,'sleep') as delay:
   self.assertEqual(probe.check_persistence(address),{'rawSSHBanner':True})
   self.assertEqual(check.call_count,2)
   delay.assert_called_once_with(16)
  with patch.object(probe,'check_persistence_once',side_effect=ValueError('invalid lane')) as check,patch.object(probe.time,'sleep') as delay:
   with self.assertRaisesRegex(ValueError,'invalid lane'):probe.check_persistence(address)
   self.assertEqual(check.call_count,1)
   delay.assert_not_called()

 def test_ss_wildcard_normalization_keeps_strict_pid_and_private_address_checks(self):
  for address,expected in [('0.0.0.0:90',True),('*:90',True),('127.0.0.1:90',False),('1.2.3.4:90',False)]:
   responses=[subprocess.CompletedProcess([],0,'553\n',''),subprocess.CompletedProcess([],0,'LISTEN 0 4096 '+address+' *:* users:(("bhttp-server",pid=553,fd=3))\n','')]
   with patch.object(m,'run',side_effect=responses):self.assertEqual(m.owned('frimps-bhttp.service','0.0.0.0:90'),expected)
  responses=[subprocess.CompletedProcess([],0,'553\n',''),subprocess.CompletedProcess([],0,'LISTEN 0 4096 *:90 *:* users:(("other",pid=554,fd=3))\n','')]
  with patch.object(m,'run',side_effect=responses):self.assertFalse(m.owned('frimps-bhttp.service','0.0.0.0:90'))
  responses=[subprocess.CompletedProcess([],0,'553\n',''),subprocess.CompletedProcess([],0,'LISTEN 0 4096 *:19091 *:* users:(("bhttp-server",pid=553,fd=3))\n','')]
  with patch.object(m,'run',side_effect=responses):self.assertFalse(m.owned('frimps-bhttp.service','127.0.0.1:19091'))
 def fixture(self,stack,path):
  for name in ('STATE','CONFIG','DROPIN','V2UNIT','MUXUNIT','BINARY','BACKEND','V1UNIT'):
   stack.enter_context(patch.object(m,name,path/name))
  stack.enter_context(patch.object(m,'BASE',path));stack.enter_context(patch.object(m,'BACKUPS',path/'backups'))
  (path/'bhttp.env').write_text('BHTTP_ENGINE=crisdev\nBHTTP_PORTS="90 8180 8081"\n')
  m.V1UNIT.write_text(LINE)
  (path/'bhttp2').mkdir();binary=path/'bhttp2/bhttp-mux-linux-amd64';binary.write_bytes(b'\x7fELFfixture')
  (path/'bhttp2/pin.json').write_text(json.dumps({'target':'linux-amd64','sha256':m.sha(binary)}))
  (path/'bhttp2/server.py').write_text('fixture backend')
  stack.enter_context(patch.object(m,'ROOT',path))
  probe=types.SimpleNamespace(check_capability=lambda _:None,check_persistence=lambda _:None,memory_preflight=lambda:None)
  stack.enter_context(patch.object(m,'module',return_value=probe))
  stack.enter_context(patch.object(m,'free'));stack.enter_context(patch.object(m,'wait'))
  calls=[]
  def run(*args,**kwargs):
   calls.append(args)
   if args[:2]==('systemctl','cat'):
    if args[2]=='frimps-bhttp.service':return subprocess.CompletedProcess(args,0,m.V1UNIT.read_text(),'')
    return subprocess.CompletedProcess(args,1,'','absent')
   return subprocess.CompletedProcess(args,0,'','')
  stack.enter_context(patch.object(m,'run',side_effect=run))
  stack.enter_context(contextlib.redirect_stdout(io.StringIO()));stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
  return calls
 def test_existing_ports_target_timeout_preserved_only_listener_moved(self):
  with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
   self.fixture(stack,Path(temp));ports,private,_=m.original()
   self.assertEqual(ports,[90,8180,8081]);self.assertEqual(private,LINE.strip().removeprefix('ExecStart=').replace('0.0.0.0:90,0.0.0.0:8180,0.0.0.0:8081',m.V1))
 def test_apply_and_repeat_do_not_replace_v1_base_or_metadata(self):
  with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
   calls=self.fixture(stack,Path(temp));before=m.original()[2];m.install();self.assertEqual(before,{p:m.sha(Path(p)) for p in before})
   record=json.loads(m.STATE.read_text());self.assertEqual(record['phase'],'active');self.assertEqual(record['ports'],[90,8180,8081]);calls.clear();m.install()
   self.assertFalse(any('restart' in a or 'enable' in a for a in calls))
 def test_failed_shared_health_automatically_restores_v1(self):
  with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
   calls=self.fixture(stack,Path(temp));stack.enter_context(patch.object(m,'health',side_effect=ValueError('probe failure')))
   with self.assertRaisesRegex(ValueError,'probe failure'):m.install()
   self.assertFalse(m.STATE.exists());self.assertFalse(m.DROPIN.exists());self.assertEqual(m.V1UNIT.read_text(),LINE)
   self.assertTrue(any(a==('systemctl','restart','frimps-bhttp.service') for a in calls))
 def test_rollback_and_repeat_restore_only_owned_paths(self):
  with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
   calls=self.fixture(stack,Path(temp));other=Path(temp)/'other-rule';other.write_text('keep');m.install();backup=json.loads(m.STATE.read_text())['backup'];m.rollback(backup);calls.clear();m.rollback(backup)
   self.assertEqual(other.read_text(),'keep');self.assertFalse(m.STATE.exists());self.assertFalse(any('restart' in a for a in calls))
 def test_modified_files_block_rollback_before_service_changes(self):
  with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
   calls=self.fixture(stack,Path(temp));m.install();backup=json.loads(m.STATE.read_text())['backup'];m.MUXUNIT.write_text('changed');calls.clear()
   with self.assertRaisesRegex(ValueError,'changed'):m.rollback(backup)
   self.assertFalse(any('disable' in a for a in calls))
 def test_interrupted_marker_includes_recoverable_backup(self):
  with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
   self.fixture(stack,Path(temp));m.install();record=json.loads(m.STATE.read_text());record['phase']='preparing';m.STATE.write_text(json.dumps(record));m.DROPIN.unlink()
   with self.assertRaisesRegex(ValueError,'Interrupted'):m.install()
   m.rollback(record['backup']);self.assertFalse(m.STATE.exists())
 def test_bad_hash_or_foreign_unit_fails_before_mutation(self):
  with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
   calls=self.fixture(stack,Path(temp));(Path(temp)/'bhttp2/bhttp-mux-linux-amd64').write_bytes(b'bad')
   with self.assertRaisesRegex(ValueError,'integrity'):m.install()
   self.assertFalse(m.STATE.exists());self.assertFalse(any('restart' in a for a in calls))
 def test_units_do_not_require_backend_for_frontend_liveness(self):
  v2,mux=m.units();self.assertIn('MemoryMax=192M',v2);self.assertIn('MemoryMax=64M',mux);self.assertNotIn('CAP_NET_ADMIN',v2+mux);self.assertNotIn('Requires=frimps-bhttp2',mux)

if __name__=='__main__':unittest.main()
