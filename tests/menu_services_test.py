import sys
import os
import json
import shlex
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH = r"C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else shutil.which("bash")
JQ = shutil.which("jq") or (str(ROOT.parent / "test-bin/jq.exe") if (ROOT.parent / "test-bin/jq.exe").exists() else None)

@unittest.skipUnless(BASH, "bash required")
class MenuServicesTest(unittest.TestCase):
    def test_optional_protocol_status_falls_back_when_helper_omits_rows(self):
        with tempfile.TemporaryDirectory() as folder:
            code = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n'
                    + self.menu_functions() + '\nstate_dir=' + shlex.quote(Path(folder).as_posix())
                    + '; script_dir=/fixture; clear() { :; }; '
                    + 'python3() { printf "2\tSlipstream\tActive\n"; }; optional_protocols_menu')
            result = self.run_shell(code, '00\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Set up Slipstream [Active]', result.stdout)
            self.assertIn('MasterDNS setup / Gen details [Not installed]', result.stdout)
            self.assertIn('Set up ICMP + SSH [Not installed]', result.stdout)

    @unittest.skipUnless(JQ, 'jq required')
    def test_dns_port_summary_tracks_installed_and_skipped_transports(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            code = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + self.menu_functions()
                    + '\nstate_dir=' + shlex.quote(state.as_posix()) + '; '
                    + 'jq() { ' + shlex.quote(Path(JQ).as_posix()) + ' "$@"; }; show_dns_transport_ports')
            result = self.run_shell(code)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.count('Not installed'), 3)
            records = {'dns-dispatch-state.json': {'phase': 'active', 'slipDomain': 'slip.example.test'},
                       'masterdns.json': {'owner': 'eng-masterdns', 'phase': 'active'},
                       'icmp.json': {'owner': 'eng-eic1'}}
            for name, record in records.items():
                (state / name).write_text(json.dumps(record))
            result = self.run_shell(code)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('Not installed', result.stdout)
            self.assertEqual(result.stdout.count('53 UDP (shared)'), 2)
            self.assertIn('ICMP Echo (no port)', result.stdout)
            self.assertNotIn('DoT TCP853 is at the resolver', result.stdout)
            (state / 'masterdns.json').write_text('{"phase":"preparing"}')
            (state / 'icmp.json').write_text('{broken')
            result = self.run_shell(code)
            self.assertEqual(result.stdout.count('Not installed'), 2)

    def test_udpx_setup_is_in_service_controls_not_account_actions(self):
        source=(ROOT/'menu-v6.sh').read_text(encoding='utf-8')
        account=source[source.index('openvpn_menu() {'):source.index('hysteria1_menu() {')]
        self.assertNotIn("item 9 'Install / verify UDPx transport'",account)
        self.assertIn("item 11 'OpenVPN certificate accounts'",account)
        code=('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n'+self.menu_functions()
              +'\nscript_dir=/fixture; clear() { :; }; pause() { :; }; bash() { printf "CALL %s\\n" "$*"; }; maintenance_menu')
        result=self.run_shell(code,'12\n00\n')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('CALL /fixture/udpx-manage.sh install',result.stdout)

    def test_openvpn_certificate_delete_requires_confirmation(self):
        for confirm,expected in [('y',True),('n',False)]:
            code=('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n'+self.menu_functions()
                  +'\nscript_dir=/fixture; clear() { :; }; pause() { :; }; pick_openvpn_certificate() { account=engcert-test; }; bash() { printf "CALL %s\\n" "$*"; }; openvpn_certificate_menu')
            if expected:
                run=self.run_shell(code,'01\nphone\n7\n02\n14\n03\n04\n05\n00\n')
                self.assertEqual(run.returncode,0,run.stderr)
                calls=[line.split('openvpn-certificates.sh ')[1].split()[0] for line in run.stdout.splitlines() if 'CALL /fixture/openvpn-certificates.sh ' in line]
                self.assertEqual(calls,['create','renew','revoke','list','export'])
                for number in range(1,7):
                    self.assertIn(f'[{number:02d}]',run.stdout)
                self.assertNotIn('[07]',run.stdout)
            result=self.run_shell(code,'06\n'+confirm+'\n00\n')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual('CALL /fixture/openvpn-certificates.sh delete engcert-test' in result.stdout,expected)

    def test_icmp_log_option_uses_owned_service_handler(self):
        code = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + self.menu_functions()
                + '\nscript_dir=/fixture; clear() { :; }; pause() { :; }; '
                + 'bash() { printf "CALL %s\\n" "$*"; }; protocol_logs_menu')
        result = self.run_shell(code, '16\n00\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CALL /fixture/maintenance-v6.sh logs icmp', result.stdout)

    def test_main_menu_xray_is_seven_and_shifted_actions_still_dispatch(self):
        source = (ROOT / 'menu-v6.sh').read_text(encoding='utf-8')
        main = source[source.rindex('\nwhile true; do'):]
        harness = ('RED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + self.menu_functions()
                   + '\nscript_dir=/fixture; load_runtime() { :; }; show_ports() { :; }; clear() { :; }; pause() { :; }; '
                   + 'maintenance_menu() { echo SERVICE_CONTROLS; }; utilities_menu() { echo UTILITIES; }; '
                   + 'settings_menu() { echo SETTINGS; }; optional_protocols_menu() { echo OPTIONAL_PROTOCOLS; }; reboot() { echo REBOOT; }; '
                   + 'bash() { printf "CALL %s\\n" "$*"; };\n' + main)
        for data, expected in [('07\n00\n', 'CALL /fixture/xray-menu.sh'),
                               ('08\n00\n', 'CALL /fixture/maintenance-v6.sh monitor'),
                               ('09\n00\n', 'SERVICE_CONTROLS'),
                               ('10\n00\n', 'CALL /fixture/maintenance-v6.sh backup'),
                               ('11\n00\n', 'UTILITIES'), ('12\n00\n', 'SETTINGS'),
                               ('13\ny\n00\n', 'REBOOT'), ('14\n00\n', 'OPTIONAL_PROTOCOLS')]:
            with self.subTest(data=data):
                result = self.run_shell(harness, data)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
                self.assertIn('[07] Xray Account Management', result.stdout)

    def test_start_stop_status_numbered_services_dispatch(self):
        groups=['hysteria1','slipstream','zivpn','udpcustom','bhttp1','bhttp2','bhttp','fastdns','udpx','masterdns','icmp']
        for action in ['start','stop','status']:
            for number,group in enumerate(groups,1):
                code=('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n'+self.menu_functions()
                      +'\nscript_dir=/fixture; clear() { :; }; pause() { :; }; '
                      +'python3() { printf "CONTROL %s\\n" "$*"; }; service_state_menu '+action)
                result=self.run_shell(code,str(number)+'\n00\n')
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('CONTROL /fixture/service-control.py '+action+' '+group,result.stdout)

    def test_service_choices_show_current_state_before_selection(self):
        code=('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n'+self.menu_functions()
              +'\nscript_dir=/fixture; clear() { :; }; '
              +'python3() { printf "1\\tHysteria 1\\tActive\\n2\\tSlipstream\\tStopped by you\\n6\\tBHTTP v2 only\\tNot installed\\n7\\tBHTTP shared\\tPartly active\\n"; }; '
              +'service_state_menu status')
        result=self.run_shell(code,'00\n')
        self.assertEqual(result.returncode,0,result.stderr)
        for label in ['Hysteria 1 [Active]','Slipstream [Stopped by you]','BHTTP v2 only [Not installed]','BHTTP shared [Partly active]']:
            self.assertIn(label,result.stdout)

    def run_shell(self, code, data=""):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "check.sh"
            script.write_bytes(code.encode("utf-8"))
            result = subprocess.run([BASH, script.as_posix()], input=data.encode("utf-8"),
                                    capture_output=True, timeout=8)
            result.stdout = result.stdout.decode("utf-8")
            result.stderr = result.stderr.decode("utf-8")
            return result

    def menu_functions(self):
        source = (ROOT / "menu-v6.sh").read_text(encoding="utf-8")
        return source[source.index("line() {"):source.rindex("\nwhile true; do")]

    def test_every_submenu_accepts_both_back_choices_and_eof(self):
        functions = self.menu_functions()
        menus = re.findall(r"^(\w+_menu)\(\) \{\n  while true; do", functions, re.M)
        self.assertEqual(len(menus), 11)
        for menu in menus:
            for data in ("0\n", "00\n", ""):
                with self.subTest(menu=menu, data=data):
                    result = self.run_shell("set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n"
                        + functions + "\nclear() { :; }; " + menu + "; echo RETURNED", data)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn("Invalid option", result.stdout)
                    self.assertIn("RETURNED", result.stdout)

    def test_certificate_menu_dispatches_all_handlers_and_returns_after_failure(self):
        cases = [
            ('01\ncustomer1\n30\n00\n', 'certificate-accounts.sh create customer1 30'),
            ('02\n01\n30\n00\n', 'certificate-accounts.sh renew customer1 30'),
            ('03\n01\n00\n', 'app-ssh-auth.sh revoke customer1 certificate-account --identity ' + 'a' * 32),
            ('04\n00\n', 'app-ssh-auth.sh bundle-list'),
            ('05\n01\n00\n', 'app-ssh-auth.sh bundle-export customer1'),
            ('06\n01\n00\n', 'certificate-details.sh customer1'),
            ('07\n01\n00\n', 'app-ssh-auth.sh shared-export customer1 --identity ' + 'a' * 32),
            ('08\n00\n', 'app-ssh-auth.sh shared-import --paste'),
            ('09\n01\n00\n', 'app-ssh-auth.sh revoke customer1 certificate-account --identity ' + 'a' * 32),
            ('10\n01\ny\n00\n', 'ssh-accounts.sh delete-certificate customer1'),
            ('11\n00\n', 'app-ssh-auth.sh proxy-export'),
            ('12\n00\n', 'app-ssh-auth.sh proxy-save'),
        ]
        for data, expected in cases:
            for exit_code in (0, 1):
                with self.subTest(action=expected, status=exit_code):
                    code = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n'
                            + self.menu_functions()
                            + '\nscript_dir=/fixture; clear() { :; }; pause() { :; }; '
                            + 'pick_certificate() { read -r selection; account=customer1; identity=' + 'a' * 32 + '; selected_local=true; }; '
                            + 'pick_ssh_account() { read -r selection; account=customer1; }; '
                            + 'bash() { printf "CALL %s\\n" "$*"; return ' + str(exit_code) + '; }; '
                            + 'app_cert_menu; echo RETURNED')
                    result = self.run_shell(code, data)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('CALL /fixture/' + expected, result.stdout)
                    self.assertIn('RETURNED', result.stdout)
                    self.assertNotIn('Invalid option', result.stdout)

    def test_private_import_is_not_in_certificate_menu(self):
        code = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + self.menu_functions()
                + '\nclear() { :; }; app_cert_menu')
        result = self.run_shell(code, '00\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('Import existing certificate JSON', result.stdout)
        self.assertIn('[06] Show certificate connection details', result.stdout)
        self.assertEqual(len(re.findall(r'^  \[\d{2}\]', result.stdout, re.M)), 13)

    @unittest.skipUnless(JQ, 'jq required')
    def test_numbered_picker_accepts_padded_choice_and_cancels_safely(self):
        rows = [dict(account='eddy',identity='a'*32,local=True,label='eddy | local'),
                dict(account='eddy',identity='b'*32,local=False,label='eddy | shared')]
        jq_function = 'jq() { ' + shlex.quote(Path(JQ).as_posix()) + ' "$@" | tr -d \'\\r\'; };\n'
        code = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + self.menu_functions() + '\n' + jq_function
                + 'if pick_account_rows ' + shlex.quote(json.dumps(rows)) + ' Certificate; then printf "SELECTED %s %s %s" "$account" "$identity" "$selected_local"; else echo CANCELLED; fi')
        result = self.run_shell(code, '02\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('SELECTED eddy ' + 'b'*32 + ' false', result.stdout)
        for data in ('0\n','00\n','99\n','bad\n','999999999999999\n',''):
            result = self.run_shell(code, data)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('CANCELLED', result.stdout)
            self.assertNotIn('SELECTED eddy', result.stdout)
        empty = self.run_shell(code.replace(shlex.quote(json.dumps(rows)), "'[]'"), '1\n')
        self.assertIn('No Certificate accounts available', empty.stdout)

    @unittest.skipUnless(JQ, 'jq required')
    def test_certificate_picker_cancellation_never_calls_handler_or_pause(self):
        rows = json.dumps([dict(account='eddy',identity='b'*32,local=False,label='eddy | shared')])
        jq_function = 'jq() { ' + shlex.quote(Path(JQ).as_posix()) + ' "$@" | tr -d \'\\r\'; };\n'
        for option in ('2','3','5','6','7','9'):
            for selection in ('0','00','99','bad'):
                code = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + self.menu_functions() + '\n' + jq_function
                    + 'script_dir=/fixture; clear() { :; }; pause() { echo PAUSED; }; '
                    + 'bash() { if [[ $2 == choices ]]; then printf "%s" ' + shlex.quote(rows)
                    + '; else echo MUTATION; fi; }; app_cert_menu; echo RETURNED')
                result = self.run_shell(code, option + '\n' + selection + '\n00\n')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('RETURNED', result.stdout)
                self.assertNotIn('MUTATION', result.stdout)
                self.assertNotIn('PAUSED', result.stdout)

    @unittest.skipUnless(JQ, 'jq required')
    def test_empty_or_failed_renewal_list_keeps_explanation_visible(self):
        jq_function = 'jq() { ' + shlex.quote(Path(JQ).as_posix()) + ' "$@" | tr -d \'\\r\'; };\n'
        prefix = ('set -u\nRED= GREEN= YELLOW= BLUE= CYAN= WHITE= BOLD= NC=\n' + self.menu_functions() + '\n' + jq_function
                  + 'script_dir=/fixture; pause() { echo PAUSED; }; ')
        empty = self.run_shell(prefix + 'bash() { echo "[]"; }; pick_certificate renew; echo RETURNED')
        self.assertIn('No locally issued certificate bundles', empty.stdout)
        self.assertIn('VPS that issued', empty.stdout)
        self.assertIn('PAUSED', empty.stdout)
        self.assertIn('RETURNED', empty.stdout)
        failed = self.run_shell(prefix + 'bash() { echo "fixture error" >&2; return 1; }; pick_certificate renew; echo RETURNED')
        self.assertIn('Could not load certificate accounts', failed.stdout)
        self.assertIn('PAUSED', failed.stdout)
        self.assertIn('fixture error', failed.stderr)

    def test_certificate_details_prints_endpoints_without_private_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / 'bhttp.env').write_bytes(b'BHTTP_PORTS="90 8180 8081"\n')
            (folder / 'hcr.env').write_bytes(b'HCR_PORT=8881\n')
            (folder / 'hcr-tls.env').write_bytes(b'HCR_TLS_PORT=8444\n')
            (folder / 'service-options.env').write_bytes(b'V6_SLOWDNS_NS=ns.example.test\n')
            source = (ROOT / 'certificate-details.sh').read_text(encoding='utf-8')
            source = '\n'.join(line for line in source.splitlines() if not line.startswith('[[ $EUID'))
            source = re.sub(r'^script_dir=.*$', 'script_dir=' + shlex.quote(ROOT.as_posix()), source, flags=re.M)
            mocks = ("export V6_STATE_DIR='" + folder.as_posix() + "'\n"
                     + r"""
bash() { return 0; }
curl() { printf '192.0.2.5'; }
jq() {
 case "$*" in
  *primaryDomain*) printf example.test ;;
  *validBefore*) printf '2030-01-01T00:00:00+00:00' ;;
  *udpCustom.password*) return 0 ;;
  *) return 1 ;;
 esac
}
set -- account1
""")
            result = self.run_shell("python3() { " + shlex.quote(Path(sys.executable).as_posix()) + ' "$@"; };\n' + mocks + source)
            self.assertEqual(result.returncode, 0, result.stderr)
            for expected in ('account1', 'example.test', '192.0.2.5', '90, 8180, 8081',
                             '8881', '8444', '50001-65535', 'ns.example.test', 'Certificate'):
                self.assertIn(expected, result.stdout)
            self.assertNotIn('PRIVATE KEY', result.stdout)
            self.assertNotIn('SocksIP', result.stdout)
            self.assertNotIn('Dropbear', result.stdout)

    def test_padded_choices_are_decimal_and_invalid_input_is_literal(self):
        for value, expected in (("0", "0"), ("00", "0"), ("01", "1"),
                                ("08", "8"), ("09", "9"), ("10", "10"),
                                ("no", "no"), ("999999999999999999999", "999999999999999999999")):
            result = self.run_shell(self.menu_functions() + '\nread_menu_option x ""; printf "%s" "$x"', value + "\n")
            self.assertEqual(result.stdout, expected, result.stderr)

    def enable_script(self):
        source = (ROOT / "enable-frimps-services.sh").read_text(encoding="utf-8")
        return "set -euo pipefail\n" + source[source.index("units='"):]

    def test_enabler_checks_every_fresh_install_required_unit(self):
        fresh = (ROOT / "install-frimps.sh").read_text(encoding="utf-8")
        required = re.search(r"required_units='([^']+)'", fresh).group(1).split()
        enabled = re.search(r"units='([^']+)'", self.enable_script()).group(1).split()
        self.assertFalse(set(required) - set(enabled))
        for optional in ("frimps-hcr", "frimps-hcr-tls", "frimps-bhttp", "frimps-bhttp-alt.socket"):
            self.assertIn(optional, enabled)
        # The proxy service is socket-activated, and cleanup is timer-activated.
        self.assertNotIn("frimps-bhttp-alt.service", enabled)
        self.assertNotIn("frimps-account-cleanup.service", enabled)

    def test_start_or_boot_enable_failure_is_not_reported_as_success(self):
        for fail_command in ("enable", "is-enabled", "is-active"):
            mock = 'systemctl() { if [[ $1 == ' + fail_command + ' && $* == *nginx* ]]; then return 1; fi; return 0; };\n'
            result = self.run_shell(mock + self.enable_script())
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("nginx", result.stderr)
            self.assertNotIn("active and enabled for boot", result.stdout)

    def test_menu_refresh_does_not_enable_operator_stopped_service(self):
        setup=('root=$(mktemp -d); trap \'rm -rf "$root"\' EXIT; '
               +'export V6_STATE_DIR="$root"; mkdir -p "$root/stopped-services"; '
               +'touch "$root/stopped-services/frimps-slipstream.service"; '
               +'systemctl() { printf "SYSTEMCTL %s\\n" "$*"; };\n')
        result=self.run_shell(setup+self.enable_script())
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('Kept operator-stopped: frimps-slipstream',result.stdout)
        self.assertNotIn('SYSTEMCTL enable --now frimps-slipstream',result.stdout)

    def test_enabler_success(self):
        result = self.run_shell('systemctl() { return 0; };\n' + self.enable_script())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("active and enabled for boot", result.stdout)
