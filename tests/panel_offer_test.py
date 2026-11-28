import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = 'C:/Program Files/Git/bin/bash.exe' if os.name == 'nt' else shutil.which('bash')


@unittest.skipUnless(BASH, 'Bash required')
class PanelOfferTest(unittest.TestCase):
    def run_offer(self, answer, status=0):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            shutil.copyfile(ROOT / 'offer-panel.sh', folder / 'offer-panel.sh')
            (folder / 'panel-install.sh').write_text('echo PANEL_CALLED\nexit ' + str(status) + '\n')
            result = subprocess.run([BASH, './offer-panel.sh'], cwd=folder, input=answer.encode(),
                                    capture_output=True)
            self.assertEqual(0, result.returncode, result.stderr)
            return (result.stdout + result.stderr).decode()

    def test_decline_blank_eof_do_not_install(self):
        for answer in ('n\n', '\n', '', 'invalid\n'):
            with self.subTest(answer=answer):
                self.assertNotIn('PANEL_CALLED', self.run_offer(answer))

    def test_opt_in_calls_standalone_installer(self):
        for answer in ('y\n', 'yes\n', 'Y\n'):
            self.assertIn('PANEL_CALLED', self.run_offer(answer))
        self.assertNotIn('--central', (ROOT / 'offer-panel.sh').read_text())

    def test_optional_failure_retains_completed_install(self):
        self.assertIn('VPN installation remains available', self.run_offer('y\n', 1))

    def test_offer_runs_after_required_services_validation(self):
        source = (ROOT / 'install-frimps.sh').read_text()
        self.assertGreater(source.index('bash "$script_dir/offer-panel.sh"'), source.index('services failed to start:'))


if __name__ == '__main__':
    unittest.main()
