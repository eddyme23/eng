import importlib.util,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('manager',Path(__file__).resolve().parents[1]/'udpx-manage.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Ownership(unittest.TestCase):
 def check(self,port,row):
  def command(*args,**kwargs):return subprocess.CompletedProcess(args,0,'123\n' if args[0]=='systemctl' else row,'')
  with patch.object(m,'run',side_effect=command):return m.owns_listener('192.0.2.1:'+str(port))
 def test_real_parser(self):
  for port in (1707,5455):
   row=f'UNCONN 0 0 192.0.2.1:{port} 0.0.0.0:* users:(("python3",pid=123,fd=4))'
   self.assertTrue(self.check(port,row))
   for bad in (row.replace('pid=123','pid=124'),row.replace('192.0.2.1','192.0.2.2'),row.replace('192.0.2.1','0.0.0.0'),row+',pid=124', 'malformed'):
    self.assertFalse(self.check(port,bad))
  with self.assertRaises(ValueError):m.checks.endpoint('192.0.2.1:1707')
 def test_delayed_binding(self):
  rows=iter(['','UNCONN 0 0 192.0.2.1:1707 0.0.0.0:* users:(("python3",pid=123,fd=4))'])
  def command(*args,**kwargs):
   out=next(rows) if args[0]=='ss' else ('123' if 'MainPID' in args else 'active')
   return subprocess.CompletedProcess(args,0,out,'')
  with patch.object(m,'run',side_effect=command),patch.object(m.time,'sleep') as sleep:
   m.wait_listeners(['192.0.2.1:1707']);sleep.assert_called_once()
 def test_timeout_and_failed_service(self):
  for state,error in [('active','timed out'),('failed','startup failed')]:
   def command(*args,**kwargs):return subprocess.CompletedProcess(args,0,('123' if 'MainPID' in args else state) if args[0]=='systemctl' else '','')
   with patch.object(m,'run',side_effect=command):
    with self.assertRaisesRegex(ValueError,error):m.wait_listeners(['192.0.2.1:1707'],timeout=0)
if __name__=='__main__':unittest.main()
