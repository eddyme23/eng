import importlib.util,unittest
from pathlib import Path
s=importlib.util.spec_from_file_location('vaydns_audit',Path(__file__).resolve().parents[1]/'vaydns-audit.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Contract(unittest.TestCase):
 def test_current_mobile_contract(self):
  value=m.contract('NS.Example.com.','ab'*32)
  self.assertTrue(value['dnsttCompatRequired']);self.assertEqual(value['recordType'],'TXT')
  self.assertEqual(value['idleTimeoutSeconds'],120);self.assertEqual(value['keepaliveSeconds'],10)
  self.assertEqual(value['sshBackend'],'127.0.0.1:22');self.assertEqual(set(value['DNSHostExamples']),{'udp','dot'})
  self.assertFalse(value['repositoryReference']['nativeDefaultWireCompatible'])
  self.assertNotIn('doh',value['DNSHostExamples'])
  self.assertFalse(any('https://' in v for v in value['DNSHostExamples'].values()))
 def test_invalid_identity(self):
  for domain,key in [('bad','ab'*32),('x.example.com','00'*32),('x.example.com','ab'*31),('x.example.com','gg'*32)]:
   with self.assertRaises(ValueError):m.contract(domain,key)
 def test_no_private_material(self):
  import json
  text=json.dumps(m.contract('ns.example.com','cd'*32))
  self.assertNotIn('privateKey',text);self.assertNotIn('password',text)
if __name__=='__main__':unittest.main()
