import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DomainMenuTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        (self.state / 'service-options.env').write_text('V6_SLOWDNS_NS=ns.old.example.test\n')
        (self.state / 'dns-dispatch-state.json').write_text(
            '{"slowDomain":"ns.old.example.test","slipDomain":"slip.old.example.test"}')
        (self.state / 'masterdns.json').write_text('{"domain":"master.old.example.test"}')
        directory = self.state / 'self-signed' / 'new.example.test'
        directory.mkdir(parents=True)
        for name in ('fullchain.pem', 'privkey.pem'):
            (directory / name).write_text('fixture')

    def run_menu(self, answers, address='145.225.85.199'):
        source = (ROOT / 'menu-v6.sh').read_text()
        functions = source[source.index('line() {'):source.rindex('\nwhile true; do')]
        credentials = self.state / 'cloudflare.ini'
        functions = functions.replace('/etc/letsencrypt/cloudflare.ini', str(credentials))
        helper = (ROOT / 'fresh-transport-options.sh').read_text()
        script = f'''set -u
RED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=
state_dir='{self.state}'
script_dir=/fixture
{functions}
{helper}
clear() {{ :; }}
pause() {{ :; }}
primary_domain() {{ printf 'old.example.test'; }}
ip() {{ if [[ "$*" == '-4 route get 1.1.1.1' ]]; then printf '1.1.1.1 dev eth0 src {address} uid 0\\n'; fi; }}
jq() {{
    command python3 -c 'import json,sys; print(json.load(open(sys.argv[2])).get(sys.argv[1].split()[0][1:], ""))' "$2" "$3"
}}
python3() {{
    if [[ "$1" == /fixture/domain-manage.py ]]; then printf 'CALL %s\\n' "$*";
    else command python3 "$@"; fi
}}
bash() {{ printf 'CALL %s\\n' "$*"; }}
settings_menu
'''
        result = subprocess.run(['bash', '-c', script], input=answers, text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_primary_options_and_confirmation(self):
        output = self.run_menu('01\nNEW.EXAMPLE.TEST.\n03\ny\n00\n')
        self.assertIn('Detected VPS IPv4: 145.225.85.199', output)
        for label in ('[01] Use existing TLS certificate', '[02] Cloudflare DNS-01 (Recommended)',
                      '[03] Generate self-signed certificate', '[00] Cancel'):
            self.assertIn(label, output)
        self.assertIn('CALL /fixture/domain-manage.py apply --primary new.example.test --ip 145.225.85.199 --self-signed', output)
        existing = self.run_menu('1\nnew.example.test\n1\ny\n0\n')
        self.assertIn('--cert ' + str(self.state / 'self-signed/new.example.test/fullchain.pem'), existing)
        for answers in ('1\nnew.example.test\n3\nn\n0\n', '1\nnew.example.test\n0\n0\n',
                        '1\n\n0\n', '1\nnew.example.test\n'):
            self.assertNotIn('CALL', self.run_menu(answers))

    def test_nameserver_options(self):
        for choice, kind in ((2, 'slow'), (3, 'slip'), (4, 'master')):
            with self.subTest(kind=kind):
                output = self.run_menu(f'{choice}\nns.new.example.test\ny\n0\n')
                self.assertIn(f'apply --{kind} ns.new.example.test --ip 145.225.85.199', output)
                self.assertNotIn('Cloudflare DNS-01', output)
        (self.state / 'dns-dispatch-state.json').unlink()
        (self.state / 'masterdns.json').unlink()
        self.assertIn('apply --slow', self.run_menu('2\nns.new.example.test\ny\n0\n'))
        for choice in (3, 4):
            self.assertIn('is not configured', self.run_menu(f'{choice}\n0\n'))

    def test_certificate_only_and_read_only_menu_paths(self):
        output = self.run_menu('05\n03\ny\n0\n')
        self.assertIn('CALL /fixture/domain-manage.py apply --self-signed', output)
        self.assertNotIn('--primary', output)
        self.assertNotIn('Detected VPS IPv4', output)
        cert = self.state / 'configured.crt'
        key = self.state / 'configured.key'
        cert.write_text('fixture')
        key.write_text('fixture')
        (self.state / 'runtime.env').write_text(
            f'V6_STORED_CERT_FILE={cert}\nV6_STORED_KEY_FILE={key}\n')
        existing = self.run_menu('05\n01\ny\n00\n')
        self.assertIn(f'apply --cert {cert} --key {key}', existing)
        self.assertNotIn('--primary', existing)
        output = self.run_menu('6\n7\n0\n')
        self.assertIn('CALL /fixture/domain-manage.py audit', output)
        self.assertIn('CALL /fixture/service-options-v6.sh', output)

    def test_private_address_fallback(self):
        output = self.run_menu('2\nns.new.example.test\n145.225.85.199\ny\n0\n', '10.0.0.2')
        self.assertIn('Could not detect a public VPS IPv4', output)
        self.assertIn('apply --slow ns.new.example.test --ip 145.225.85.199', output)

    def test_cloudflare_credentials_choice(self):
        credentials = self.state / 'cloudflare.ini'
        credentials.write_text('fixture')
        output = self.run_menu('1\nnew.example.test\n2\ny\n0\n')
        self.assertIn('--cloudflare-credentials ' + str(credentials), output)
        self.assertEqual(credentials.read_text(), 'fixture')
        credentials.unlink()
        self.assertNotIn('CALL', self.run_menu('5\n2\nfixture-token-for-test\nn\n0\n'))
        self.assertFalse(credentials.exists())
        output = self.run_menu('5\n2\nfixture-token-for-test\ny\n0\n')
        self.assertIn('apply --cloudflare-credentials ' + str(credentials), output)
        self.assertNotIn('fixture-token-for-test', output)
        self.assertEqual(credentials.stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
