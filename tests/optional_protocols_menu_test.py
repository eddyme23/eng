import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else shutil.which('bash')


@unittest.skipUnless(BASH, 'Bash required')
class OptionalMenu(unittest.TestCase):
    def run_menu(self, answers, override='', installed=False):
        source = (ROOT / 'menu-v6.sh').read_text(encoding='utf-8')
        functions = source[source.index('line() {'):source.rindex('\nwhile true; do')]
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            if installed:
                (folder / 'dns-dispatch-state.json').write_text('{}')
            helpers = 'source "' + (ROOT / 'fresh-transport-options.sh').as_posix() + '"\n'
            code = ('set -u\n' + helpers + 'RED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + functions +
                    '\nscript_dir=/fixture; state_dir="$TEST_STATE"; clear() { :; }; pause() { :; }; '
                    'primary_domain() { echo fr.example.test; }; '
                    'load_service_options() { V6_SLOWDNS_NS=ns.example.test; }; '
                    'ip() { echo "1.1.1.1 dev eth0 src 192.0.2.1"; }; '
                    'python3() { printf "2\\tSlipstream\\tNot installed\\n10\\tMasterDNS\\tNot installed\\n11\\tICMP + SSH experimental\\tNot installed\\n"; }; '
                    'bash() { printf "CALL %s\\n" "$*"; };\n' + override +
                    '\noptional_protocols_menu; echo RETURNED\n')
            script = folder / 'menu.sh'
            script.write_bytes(code.encode())
            result = subprocess.run([BASH, script.as_posix()], input=answers.encode(),
                                    env=dict(os.environ, TEST_STATE=folder.as_posix()),
                                    capture_output=True, timeout=10)
            result.stdout = result.stdout.decode()
            result.stderr = result.stderr.decode()
            return result

    def test_back_and_eof_without_service_changes(self):
        for answer in ('0\n', '00\n', ''):
            result = self.run_menu(answer)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('RETURNED', result.stdout)
            self.assertNotIn('CALL ', result.stdout)
            self.assertIn('Set up Slipstream [Not installed]', result.stdout)

    def test_slipstream_uses_existing_primary_and_slowdns(self):
        result = self.run_menu('01\ny\n00\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CALL /fixture/offer-slipstream.sh fr.example.test ns.example.test', result.stdout)
        self.assertNotIn('slowdns-install.sh', result.stdout)

    def test_cancel_and_missing_configuration_never_installs(self):
        for answer in ('1\nn\n0\n', '3\nn\n0\n', '3\n0\n0\n'):
            result = self.run_menu(answer)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('CALL ', result.stdout)
        result = self.run_menu('1\n0\n', 'load_service_options() { V6_SLOWDNS_NS=; };')
        self.assertNotIn('CALL ', result.stdout)
        self.assertIn('Configure the existing', result.stdout)

    def test_icmp_uses_detected_ip_without_an_address_prompt(self):
        result = self.run_menu('3\ny\n0\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CALL /fixture/icmp-manage.sh install --listen 192.0.2.1', result.stdout)
        self.assertIn('IPv4 automatically: 192.0.2.1', result.stdout)

    def test_icmp_detection_failure_returns_without_install(self):
        result = self.run_menu('3\n0\n', 'ip() { return 1; };')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('CALL ', result.stdout)
        self.assertIn('no setup performed', result.stdout)

    def test_masterdns_dependency_and_existing_submenu(self):
        result = self.run_menu('2\n0\n')
        self.assertNotIn('CALL ', result.stdout)
        self.assertIn('Set up Slipstream with option 01 first', result.stdout)
        result = self.run_menu('2\n0\n', 'masterdns_menu() { echo MASTERDNS_MENU; };', installed=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('MASTERDNS_MENU', result.stdout)

    def test_exports_and_failed_setup_return_to_menu(self):
        for answer, expected in (('4\n0\n', 'dns-dispatch.sh export'), ('5\n0\n', 'icmp-manage.sh export')):
            result = self.run_menu(answer)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(expected, result.stdout)
        result = self.run_menu('1\ny\n0\n', 'bash() { echo SETUP_FAILED; return 1; };')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('SETUP_FAILED', result.stdout)
        self.assertIn('RETURNED', result.stdout)


if __name__ == '__main__':
    unittest.main()
