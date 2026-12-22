import json
import re
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class UdpRangesTest(unittest.TestCase):
    def render(self, reserved=False):
        bash = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else shutil.which('bash')
        jq = shutil.which('jq') or (str(ROOT.parent/'test-bin/jq.exe') if (ROOT.parent/'test-bin/jq.exe').exists() else None)
        if not bash or not jq:
            self.skipTest('Bash/jq required')
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            if reserved:
                (state/'udpx-1707-reservation.json').write_text(json.dumps(dict(schema=1,owner='eng-udpx-1707',port=1707)))
            source=(ROOT/'udp-routing.sh').read_text(encoding='utf-8')
            source=source.replace('[[ "${EUID}" -eq 0 ]] || die \'run as root\'', ':')
            prefix='nft() { if [[ $1 == list ]]; then return 1; elif [[ $1 == -c ]]; then cat "$3"; fi; };\njq() { "'+Path(jq).as_posix()+'" "$@"; };\n'
            result=subprocess.run([bash,'-c',prefix+source,'fixture','check'],env=dict(os.environ,V6_STATE_DIR=state.as_posix(),V6_PUBLIC_INTERFACE='eth0'),capture_output=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr)
            return result.stdout.decode()

    def test_all_ports_preserve_dedicated_protocols(self):
        source = (ROOT / 'udp-routing.sh').read_text(encoding='utf-8')
        rendered = self.render()
        rules = re.findall(r'udp dport (\d+-\d+) dnat to (\S+)', rendered)
        def resolve(port):
            if port in (53, 443, 1194, 4000):
                return 'direct'
            for span, target in rules:
                lo, hi = map(int, span.split('-'))
                if lo <= port <= hi:
                    return target
            return 'unallocated'
        for port in range(1, 65536):
            if port in (53, 443, 1194, 4000): expected = 'direct'
            elif 1195 <= port <= 3999: expected = '169.254.240.2'
            elif 6000 <= port <= 19999: expected = ':5667'
            elif 20000 <= port <= 50000: expected = ':36712'
            elif 50001 <= port <= 65535: expected = ':36717'
            else: expected = 'unallocated'
            self.assertEqual(resolve(port), expected, port)
        self.assertIn('udp dport { 53, 443, 1194, 4000 } accept', rendered)
        self.assertIn('iifname "$public_if" meta l4proto udp accept', source)
        for script in ('udp-routing.sh', 'socksip-network.sh', 'wireguard-nat.sh'):
            self.assertNotIn('iptables', (ROOT / script).read_text(encoding='utf-8').replace('legacy iptables rules', 'legacy rules'))

    def test_reservation_excludes_only1707_from_socksip(self):
        original=self.render()
        reserved=self.render(True)
        self.assertIn('udp dport { 1195-1706, 1708-3999 } dnat to 169.254.240.2',reserved)
        self.assertIn('1707 } accept',reserved)
        for port in range(1195,4000):
            forwarded=1195<=port<=1706 or 1708<=port<=3999
            self.assertEqual(forwarded,port!=1707)
        for rule in ('6000-19999 dnat to :5667','20000-50000 dnat to :36712','50001-65535 dnat to :36717'):
            self.assertIn(rule,original)
            self.assertIn(rule,reserved)

    def test_metadata_matches_ranges(self):
        text = (ROOT / 'install-v6.sh').read_text(encoding='utf-8')
        body = re.search(r'cat > "\$state_dir/routes.json" <<EOF\n(.*?)\nEOF', text, re.S).group(1)
        data = json.loads(body)
        self.assertEqual(data['udpCustomRanges'], ['50001-65535'])
        self.assertEqual(data['socksipRanges'], ['1195-3999'])
        self.assertIn('socksip', data['protocols'])


if __name__ == '__main__':
    unittest.main()
