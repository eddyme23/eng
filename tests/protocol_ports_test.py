import re,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class PortContracts(unittest.TestCase):
 def test_openvpn_health_tracks_actual_listener_owners(self):
  install=(ROOT/'openvpn-install.sh').read_text(encoding='utf-8')
  health=(ROOT/'service-health-v6.sh').read_text(encoding='utf-8')
  checks={unit:(proto,int(port)) for unit,proto,port in re.findall(r'^(frimps-openvpn-\S+) ([tu]) (\d+)$',health,re.M)}
  backend=re.search(r'frimps-tcp.conf.*?<<.EOF.\n(.*?)\nEOF',install,re.S).group(1)
  backend_port=int(re.search(r'^port (\d+)$',backend,re.M).group(1))
  gateway_port=int(re.search(r"\.listen\((\d+),'0.0.0.0'\)",install).group(1))
  tls_port=int(re.search(r'^accept = 0.0.0.0:(\d+)$',install,re.M).group(1))
  self.assertEqual(checks['frimps-openvpn-tcp.service'],('t',backend_port))
  self.assertEqual(checks['frimps-openvpn-gateway.service'],('t',gateway_port))
  self.assertEqual(checks['frimps-openvpn-stunnel.service'],('t',tls_port))
  self.assertNotEqual(backend_port,gateway_port)
 def test_hysteria_zivpn_and_udp_custom_targets_match_health(self):
  health=(ROOT/'service-health-v6.sh').read_text()
  sources=[('hysteria1-render.sh',r'listen_port:(\d+)','hysteria1-server.service'),('zivpn-install.sh',r'listen:":(\d+)"','zivpn.service'),('udp-custom-install.sh',r'listen = ":(\d+)"','frimps-udp-custom.service')]
  routing=(ROOT/'udp-routing.sh').read_text()
  for file,pattern,unit in sources:
   port=int(re.search(pattern,(ROOT/file).read_text()).group(1))
   self.assertIn(unit+' u '+str(port),health)
   self.assertIn('dnat to :'+str(port),routing)
 def test_postflight_supports_shared_dns_and_udpx_reservation(self):
  post=(ROOT/'postflight-v6.sh').read_text()
  self.assertIn('dns-dispatch-state.json',post)
  self.assertIn('"$script_dir/dns-dispatch.sh" audit',post)
  self.assertIn('"$script_dir/udpx-1707.sh" audit',post)
if __name__=='__main__':unittest.main()
