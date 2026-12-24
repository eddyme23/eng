import importlib.util
from pathlib import Path
import unittest
import tempfile
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
def module(name,file):
 s=importlib.util.spec_from_file_location(name,ROOT/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=module('udpx_manager','udpx-manage.py')
r=module('udpx_relay','udpx-relay.py')

class UDPxTests(unittest.TestCase):
 def test_port_conflicts(self):
  for port in (53,1194,1707,4000,5667,6000,50001):
   with self.assertRaises(ValueError):m.checks.endpoint('192.0.2.1:'+str(port))
  self.assertEqual(m.checks.endpoint('192.0.2.1:5455')[1],5455)
 def test_catchall_rejected(self):
  with self.assertRaises(ValueError):m.checks.check_legacy('-A PREROUTING -p udp --dport 1:65535 -j DNAT --to-destination :36717',5455)
 def test_source_has_no_firewall_mutation(self):
  source=(ROOT/'udpx-manage.py').read_text()
  self.assertNotIn("'-A'",source)
  self.assertNotIn('iptables -',source)
 def test_refuses_unmanaged(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);u=p/'unit';u.write_text('foreign')
   with patch.multiple(m,STATE=p/'state',UNIT_FILE=u,SCRIPT=p/'relay',KEY=p/'key'):
    with self.assertRaisesRegex(ValueError,'Unmanaged'):m.install(type('Args',(),{'listen':None})())
 def test_retry_and_limits(self):
  key=r.X25519PrivateKey.generate();client=r.X25519PrivateKey.generate();ephemeral=r.X25519PrivateKey.generate()
  relay=r.Relay(('127.0.0.1',0),('127.0.0.1',1194),key,max_sessions=1)
  addr=('127.0.0.1',19991);hello=b'\x11'+r.public(client)+r.public(ephemeral)
  try:
   relay.hello(hello,addr);session=relay.sessions[addr]
   relay.hello(hello,addr)
   self.assertIs(relay.sessions[addr],session)
   relay.hello(hello,('127.0.0.1',19992));self.assertEqual(len(relay.sessions),1)
   ee=ephemeral.exchange(r.X25519PublicKey.from_public_bytes(session['reply'][5:37]));ss=client.exchange(key.public_key())
   c=r.ChaCha20Poly1305(r.digest(r.digest(ee+ss)+b'udpa-c2s'))
   nonce=b'\0'*4+(1).to_bytes(8,'big');packet=b'\x10'+nonce+c.encrypt(nonce,b'hello',None)
   forged=b'\x10'+b'\0'*4+(9999).to_bytes(8,'big')+b'x'*20
   relay.incoming(forged,addr);self.assertEqual(session['high'],0)
   relay.incoming(packet,addr);self.assertEqual(session['high'],1)
   window=session['window'];relay.incoming(packet,addr);self.assertEqual(session['window'],window)
  finally:
   for a in list(relay.sessions):relay.drop(a)
   relay.sock.close();relay.selector.close()


# Additional manager transaction regression cases.
class ManagerTransactions(unittest.TestCase):
 def lifecycle(self,fail):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);paths={'STATE':root/'state.json','UNIT_FILE':root/'unit','SCRIPT':root/'relay.py','KEY':root/'private'/'key'}
   import subprocess
   calls=[]
   def command(*args,**kwargs):
    calls.append(args)
    if args[:3]==('ip','-o','-4'):out='inet 192.0.2.1/24'
    elif args[:2]==('systemctl','show'):out='123\n'
    elif args[:2]==('ss','-Hlunp') and paths['STATE'].exists():out='UNCONN 0 0 192.0.2.1:5455 0.0.0.0:* users:(("python3",pid=123,fd=4))\n'
    else:out=''
    if fail and args[:3]==('systemctl','enable','--now'):raise ValueError('fixture start failure')
    return subprocess.CompletedProcess(args,0,out,'')
   with patch.multiple(m,**paths),patch.object(m.checks,'backend'),patch.object(m.checks,'network_check'),patch.object(m.checks,'owns',return_value=True),patch.object(m,'run',side_effect=command),patch.object(m.socket,'socket'):
    args=type('Args',(),{'listen':'192.0.2.1:5455'})()
    if fail:
     with self.assertRaisesRegex(ValueError,'fixture start failure'):m.install(args)
     for p in paths.values():self.assertFalse(p.exists())
    else:
     m.install(args)
     key=paths['KEY'].read_bytes();count=len(calls)
     m.install(args)
     self.assertEqual(paths['KEY'].read_bytes(),key)
     self.assertFalse(any(c[:3]==('systemctl','enable','--now') for c in calls[count:]))
     unit=paths['UNIT_FILE'].read_text()
     self.assertIn('DynamicUser=yes',unit);self.assertIn('LoadCredential=server.key:',unit)
     self.assertIn('--key-file ${CREDENTIALS_DIRECTORY}/server.key',unit)
     self.assertIn('CapabilityBoundingSet=\n',unit)
 def test_install_idempotent(self):self.lifecycle(False)
 def test_failed_start_rolls_back(self):self.lifecycle(True)

if __name__=='__main__':unittest.main()
