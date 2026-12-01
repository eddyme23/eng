import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else shutil.which('bash')


@unittest.skipUnless(BASH, 'Bash required')
class SlipstreamOfferTest(unittest.TestCase):
    def offer(self, answer, status=0):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for name in ('offer-slipstream.sh', 'slipstream-install.py', 'slipstream-test.py'):
                shutil.copyfile(ROOT / name, folder / name)
            (folder / 'slipstream-install.sh').write_text('printf "SLIPSTREAM_INSTALL %s\\n" "$*"\nexit ' + str(status) + '\n')
            (folder / 'bin').mkdir()
            interpreter = folder / 'bin/python3'
            interpreter.write_text('#!/usr/bin/env bash\nexec "$SLIP_TEST_PY" "$@"\n')
            interpreter.chmod(0o755)
            env = dict(os.environ, SLIP_TEST_PY=sys.executable.replace('\\', '/'))
            env['PATH'] = str(folder / 'bin') + os.pathsep + env.get('PATH', '')
            result = subprocess.run([BASH, './offer-slipstream.sh', 'fr.example.com', 'ns-fr.example.com'],
                                    input=answer.encode(), cwd=folder, env=env, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            return (result.stdout + result.stderr).decode()

    def test_skip_blank_no_eof_invalid_answer_never_installs(self):
        for answer in ('n\n', '\n', '', 'invalid\n'):
            with self.subTest(answer=answer):
                self.assertNotIn('SLIPSTREAM_INSTALL', self.offer(answer))

    def test_yes_default_or_custom_domain_passes_both_domains(self):
        output = self.offer('y\n\n')
        self.assertIn('--domain slip-fr.example.com', output)
        self.assertIn('--slowdns-domain ns-fr.example.com', output)
        self.assertIn('--domain tunnel.example.com', self.offer('yes\ntunnel.example.com\n'))

    def test_domain_zero_or_eof_skips(self):
        for answer in ('y\n0\n', 'y\n'):
            self.assertNotIn('SLIPSTREAM_INSTALL', self.offer(answer))

    def test_invalid_or_overlapping_domain_reprompts(self):
        output = self.offer('y\nns-fr.example.com\nno;command.example.com\nslip.example.com\n')
        self.assertEqual(output.count('SLIPSTREAM_INSTALL'), 1)
        self.assertIn('--domain slip.example.com', output)

    def test_optional_failure_does_not_fail_core_install(self):
        output = self.offer('y\nslip.example.com\n', 1)
        self.assertIn('completed VPN installation remains available', output)
        self.assertNotIn('active and enabled for boot', output)

    def test_prompt_after_required_validation_and_before_panel(self):
        source = (ROOT / 'install-frimps.sh').read_text()
        offer = source.index('bash "$script_dir/offer-slipstream.sh"')
        self.assertGreater(offer, source.index('services failed to start:'))
        self.assertLess(offer, source.index('bash "$script_dir/offer-panel.sh"'))


if __name__ == '__main__':
    unittest.main()
