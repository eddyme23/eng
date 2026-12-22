import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
BASH='C:/Program Files/Git/bin/bash.exe' if os.name=='nt' else shutil.which('bash')

@unittest.skipUnless(BASH,'Bash required')
class DefaultTransportActivation(unittest.TestCase):
    def activate(self,installed=True,fail=''):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'routes.json').write_text('{}')
            (root/'service-options.env').write_text('V6_SLOWDNS_NS=ns.example.com\n')
            if installed:(root/'bhttp.env').write_text('installed')
            for name in ['bhttp-install.sh','offer-bhttp2.sh','offer-slipstream.sh','fastdns-manage.sh','udpx-manage.sh','udpx-1707.sh']:
                (root/name).write_bytes(('printf "CALL '+name+' %s\\n" "$*"\n'+('exit 1\n' if name==fail else '')).encode())
            source=(ROOT/'activate-default-transports.sh').read_text(encoding='utf-8')
            source=re.sub(r'^script_dir=.*$', 'script_dir="$V6_STATE_DIR"',source,flags=re.M)
            source=source.replace("[[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }",':')
            harness='apt-get() { :; }; jq() { echo example.com; }; systemctl() { printf "SYSTEMCTL %s\\n" "$*"; };\n'+source
            return subprocess.run([BASH,'-c',harness,'activation','slip.example.com'],env=dict(os.environ,V6_STATE_DIR=str(root).replace('\\','/')),capture_output=True,text=True)
    def test_existing_base_and_domains_not_recreated(self):
        result=self.activate()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertNotIn('CALL bhttp-install.sh',result.stdout)
        self.assertLess(result.stdout.index('CALL udpx-manage.sh install'),result.stdout.index('CALL udpx-1707.sh activate'))
        self.assertIn('CALL offer-slipstream.sh example.com ns.example.com slip.example.com',result.stdout)
        for unit in ['frimps-bhttp2','frimps-bhttp-mux','frimps-slipstream','frimps-dns-dispatch','frimps-udpx']:
            self.assertIn('SYSTEMCTL enable --now '+unit,result.stdout)
            self.assertIn('SYSTEMCTL is-enabled --quiet '+unit,result.stdout)
    def test_fresh_install_reserves_port_after_routing_and_base(self):
        source=(ROOT/'install-frimps.sh').read_text()
        self.assertLess(source.index('bash "$script_dir/apply-legacy-udp-fix.sh"'),source.index('bash "$script_dir/udpx-manage.sh" install'))
        self.assertLess(source.index('bash "$script_dir/udpx-manage.sh" install'),source.index('bash "$script_dir/udpx-1707.sh" activate'))

    def test_missing_base_is_installed_before_frontend(self):
        result=self.activate(installed=False)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertLess(result.stdout.index('CALL bhttp-install.sh'),result.stdout.index('CALL offer-bhttp2.sh'))
    def test_failed_transport_setup_never_reports_success(self):
        for name in ['offer-bhttp2.sh','offer-slipstream.sh','fastdns-manage.sh','udpx-manage.sh','udpx-1707.sh']:
            result=self.activate(fail=name)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn('are active and enabled for boot',result.stdout)

if __name__=='__main__':unittest.main()
