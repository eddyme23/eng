import os
from pathlib import Path
import shutil
import subprocess
import unittest
ROOT=Path(__file__).resolve().parents[1]
BASH=r"C:/Program Files/Git/bin/bash.exe" if os.name=="nt" else shutil.which("bash")
class RetiredVaydnsTest(unittest.TestCase):
    @unittest.skipUnless(BASH,"bash required")
    def test_retired_command_cannot_remove_current_dispatcher(self):
        result=subprocess.run([BASH,str(ROOT/"remove-vaydns.sh")],capture_output=True,text=True)
        self.assertEqual(result.returncode,1)
        self.assertIn("No services, files or DNS routing were changed",result.stderr)
        source=(ROOT/"remove-vaydns.sh").read_text(encoding="utf-8")
        for mutation in ["systemctl", "rm -", "mv ", "refresh-menu"]:self.assertNotIn(mutation,source)
