import os,re,shutil,subprocess,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class MultiDevice(unittest.TestCase):
 def test_actual_tcp_template_and_udp_derivation_keep_multidevice_and_auth(self):
  source=(ROOT/'openvpn-install.sh').read_text(encoding='utf-8')
  tcp=re.search(r"cat > /etc/openvpn/server/frimps-tcp.conf <<'EOF'\n(.*?)\nEOF",source,re.S).group(1)
  derivation=source[source.index('sed '+chr(92)+'\n'):]
  derivation=derivation[:derivation.index('chmod 600')]
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);(root/'tcp').write_text(tcp)
   script=derivation.replace('/etc/openvpn/server/frimps-tcp.conf',(root/'tcp').as_posix()).replace('/etc/openvpn/server/frimps-udp.conf',(root/'udp').as_posix())
   subprocess.run([('C:/Program Files/Git/bin/bash.exe' if os.name=='nt' else shutil.which('bash')),'-c',script],check=True)
   udp=(root/'udp').read_text()
  for config in (tcp,udp):
   self.assertEqual(config.splitlines().count('duplicate-cn'),1)
   self.assertIn('username-as-common-name',config)
   self.assertIn('auth-user-pass-verify /usr/local/libexec/frimps-v6-openvpn-auth via-file',config)
   self.assertIn('tls-crypt /etc/openvpn/tls-crypt.key',config)
  self.assertIn('proto tcp-server',tcp)
  self.assertIn('proto udp',udp)
  self.assertIn('server 10.8.0.0 255.255.255.0',tcp)
  self.assertIn('server 10.9.0.0 255.255.255.0',udp)
if __name__=='__main__':unittest.main()
