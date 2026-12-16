import itertools
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else shutil.which('bash')


@unittest.skipUnless(BASH, 'Bash required')
class FreshOptions(unittest.TestCase):
    def shell(self, code, answers='', extra=None):
        env = dict(os.environ, OPTIONS=(ROOT / 'fresh-transport-options.sh').as_posix())
        env.update(extra or {})
        result = subprocess.run([BASH, '-c', 'set -euo pipefail\nsource "$OPTIONS"\n' + code],
                                input=answers.encode(), capture_output=True, timeout=10, env=env)
        result.stdout = result.stdout.decode()
        result.stderr = result.stderr.decode()
        return result

    def test_all_enable_skip_prompt_combinations(self):
        for slip, master, icmp in itertools.product((0, 1), repeat=3):
            with self.subTest(slip=slip, master=master, icmp=icmp):
                replies = ['y' if slip else 'n', 'y' if master else 'n']
                if master and not slip:
                    replies.append('n')  # Explicitly decline the dependency.
                replies.append('y' if icmp else 'n')
                result = self.shell('fresh_transport_choices\nprintf "CHOICES %s %s %s\\n" "$install_slipstream" "$install_masterdns" "$install_icmp"', '\n'.join(replies) + '\n')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('CHOICES %d %d %d' % (slip, master if slip else 0, icmp), result.stdout)

    def test_masterdns_dependency_needs_explicit_agreement(self):
        result = self.shell('fresh_transport_choices\nprintf "CHOICES %s %s %s\\n" "$install_slipstream" "$install_masterdns" "$install_icmp"', 'n\ny\ny\nn\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CHOICES 1 1 0', result.stdout)
        self.assertIn('requires the shared DNSTT/Slipstream dispatcher', result.stderr)

    def test_eof_never_installs(self):
        result = self.shell('fresh_transport_choices\necho READY_TO_INSTALL')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('READY_TO_INSTALL', result.stdout)

    def test_blank_defaults_and_saved_skip_choices(self):
        code = 'fresh_transport_choices\nprintf "CHOICES %s %s %s\\n" "$install_slipstream" "$install_masterdns" "$install_icmp"'
        result = self.shell(code, '\n\n\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CHOICES 1 0 0', result.stdout)
        result = self.shell(code, '\n\n\n', dict(V6_INSTALL_SLIPSTREAM='0', V6_INSTALL_MASTERDNS='0', V6_INSTALL_ICMP='0'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CHOICES 0 0 0', result.stdout)

    def apply(self, slip, master, icmp, failure=''):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for name in ('offer-slipstream.sh', 'masterdns-manage.sh', 'icmp-manage.sh'):
                (folder / name).write_bytes(('printf "CALL ' + name + ' %s\\n" "$*"\n' + ('exit 1\n' if name == failure else '')).encode())
            code = ('script_dir="$STUBS"\ndomain=fr.example.test\nslowdns_ns=ns.fr.example.test\n'
                    'slipstream_ns=slip.fr.example.test\nmasterdns_ns=master.fr.example.test\nicmp_ip=192.0.2.1\n'
                    'install_slipstream=%d\ninstall_masterdns=%d\ninstall_icmp=%d\n' % (slip, master, icmp) +
                    'fresh_transport_apply\necho REQUIRED\nfresh_transport_units\necho FINISHED\n')
            return self.shell(code, extra=dict(STUBS=folder.as_posix()))

    def test_apply_and_required_units_match_selected_services(self):
        for slip, master, icmp in itertools.product((0, 1), repeat=3):
            if master and not slip:
                continue
            with self.subTest(slip=slip, master=master, icmp=icmp):
                result = self.apply(slip, master, icmp)
                self.assertEqual(result.returncode, 0, result.stderr)
                for selected, script, unit in ((slip, 'offer-slipstream.sh', 'frimps-slipstream'),
                                                (master, 'masterdns-manage.sh', 'frimps-masterdns'),
                                                (icmp, 'icmp-manage.sh', 'frimps-icmp')):
                    self.assertEqual('CALL ' + script in result.stdout, bool(selected))
                    self.assertEqual(unit in result.stdout.split('REQUIRED')[1], bool(selected))
                self.assertNotIn('slowdns-install', result.stdout)
                self.assertNotIn('stop', result.stdout)

    def test_failure_stops_later_installation(self):
        for failed in ('offer-slipstream.sh', 'masterdns-manage.sh', 'icmp-manage.sh'):
            result = self.apply(1, 1, 1, failed)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('FINISHED', result.stdout)
            if failed != 'icmp-manage.sh':
                self.assertNotIn('CALL icmp-manage.sh', result.stdout)

    def test_fresh_installer_preserves_core_and_conditional_checks(self):
        source = (ROOT / 'install-frimps.sh').read_text(encoding='utf-8')
        self.assertLess(source.index('fresh_transport_choices'), source.index("note 'Installing Debian dependencies'"))
        self.assertLess(source.index('bash "$script_dir/slowdns-install.sh"'), source.index('\nfresh_transport_apply'))
        required = source[source.index("required_units='"):source.index('for unit in $required_units')]
        self.assertIn('frimps-slowdns', required)
        self.assertIn('$(fresh_transport_units)', required)
        self.assertNotIn('frimps-slipstream', required)
        for option in ('V6_INSTALL_SLIPSTREAM', 'V6_INSTALL_MASTERDNS', 'V6_INSTALL_ICMP'):
            self.assertIn("printf '" + option + '=%q', source)


if __name__ == '__main__':
    unittest.main()
