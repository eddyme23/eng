import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, MagicMock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('fastdns',ROOT/'fastdns-manage.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class FastDns(unittest.TestCase):
    def test_arm64_release_pin(self):
        with patch('platform.machine', return_value='aarch64'):
            arm = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(arm)
        self.assertEqual(arm.ARCH, 'arm64')
        self.assertTrue(arm.URL.endswith('fastdns-server-linux-arm64'))
        self.assertEqual(arm.SHA, 'b8f4dd9f2a3d4ad3a894e78e178313d795087c8c1c3ea5a7d846bd3aee5aabd7')

    def test_ports(self):
        self.assertEqual(m.endpoint('192.0.2.1:5454'),('192.0.2.1',5454))
        for port in [53,1194,4000,5667,6000,50001]:
            with self.assertRaises(ValueError):m.endpoint('192.0.2.1:'+str(port))
        with self.assertRaises(ValueError):m.endpoint('0.0.0.0:5454')
    def test_legacy_overlap(self):
        for ports in ['1:65535','5454','5400:5500']:
            with self.assertRaises(ValueError):m.check_legacy('-A PREROUTING -p udp --dport '+ports+' -j DNAT --to-destination :36717',5454)
        m.check_legacy('-A PREROUTING -p udp --dport 50001:65535 -j DNAT --to-destination :36717',5454)
    def test_nft_overlap_and_reserved_ranges(self):
        def rules(a,b):return {'nftables':[{'rule':{'family':'ip','expr':[{'match':{'left':{'payload':{'protocol':'udp','field':'dport'}},'right':{'range':[a,b]}}},{'redirect':{'port':36717}}]}}]}
        m.check_nat(rules(50001,65535),5454)
        with self.assertRaises(ValueError):m.check_nat(rules(1,65535),5454)
    def lifecycle(self,fail=False,adopt=False):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);payload=b'fixture binary';binary=root/'source';binary.write_bytes(payload)
            paths={'BASE':root/'state','STATE':root/'state/fastdns.json','BINARY':root/'libexec/fastdns','UNIT_FILE':root/'units/frimps-fastdns.service','BACKUPS':root/'backups','SHA':hashlib.sha256(payload).hexdigest()}
            calls=[]
            def run(*args,**kwargs):
                calls.append(args)
                if args[:2]==('systemctl','cat'):return subprocess.CompletedProcess(args,1,'','')
                if fail and args[:3]==('systemctl','enable','--now'):raise ValueError('startup failure')
                return subprocess.CompletedProcess(args,0,'active','')
            with patch.multiple(m,**paths),patch.object(m,'backend'),patch.object(m,'network_check'),patch.object(m,'owns',return_value=True),patch.object(m,'run',side_effect=run),patch.object(m.socket,'socket',return_value=MagicMock()),patch.object(m,'test_command',return_value=['/old/fastdns','-listen','192.0.2.1:5454','-upstream','127.0.0.1:1194'] if adopt else None):
                args=argparse.Namespace(listen='192.0.2.1:5454',binary=str(binary),adopt_test=adopt)
                sentinel=root/'openvpn.key';sentinel.write_text('unchanged')
                if fail:
                    with self.assertRaisesRegex(ValueError,'startup failure'):m.install(args)
                    for key in ['STATE','BINARY','UNIT_FILE']:self.assertFalse(paths[key].exists())
                    if adopt:self.assertTrue(any(c[0]=='systemd-run' for c in calls))
                else:
                    m.install(args);record=json.loads(paths['STATE'].read_text())
                    self.assertEqual(record['port'],5454)
                    before=len(calls);m.install(args)
                    self.assertFalse(any(c[:2]==('systemctl','enable') for c in calls[before:]))
                    text=paths['UNIT_FILE'].read_text();self.assertIn('DynamicUser=yes',text);self.assertNotIn('CAP_NET_ADMIN',text)
                    m.uninstall();self.assertFalse(paths['STATE'].exists())
                self.assertEqual(sentinel.read_text(),'unchanged')
                self.assertFalse(any(c[0] in ('nft','iptables','iptables-legacy') for c in calls))
    def test_install_repeat_and_remove(self):self.lifecycle()
    def test_failed_start_rolls_back(self):self.lifecycle(fail=True)
    def test_adoption_failure_restores_temporary(self):self.lifecycle(fail=True,adopt=True)
    def test_unmanaged_unit_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.multiple(m,STATE=root/'state',UNIT_FILE=root/'unit',BINARY=root/'binary'),patch.object(m,'run',return_value=subprocess.CompletedProcess([],0,'foreign','')) as run:
                with self.assertRaisesRegex(ValueError,'Unmanaged'):m.install(argparse.Namespace(listen=None,binary=None,adopt_test=True))
                self.assertEqual(run.call_args.args,('systemctl','cat',m.UNIT))
    def test_protocol_agnostic_legacy_catchall_is_rejected(self):
        with self.assertRaises(ValueError):m.check_legacy('-A PREROUTING -j DNAT --to-destination :36717',5454)
        with self.assertRaises(ValueError):m.check_legacy('-A PREROUTING --dport 1:65535 -j DNAT --to-destination :36717',5454)
    def test_inverted_legacy_rule_is_not_misread_as_reservation(self):
        with self.assertRaises(ValueError):m.check_legacy('-A PREROUTING -p udp ! --dport 53 -j REDIRECT --to-ports 36717',5454)
    def test_ambiguous_nft_redirect_refuses_install(self):
        with self.assertRaises(ValueError):m.check_nat({'nftables':[{'rule':{'family':'inet','expr':[{'redirect':{'port':36717}}]}}]},5454)
    def test_integrated(self):
        for name in ['install-frimps.sh','activate-default-transports.sh','protocol-health-v6.sh','openvpn-accounts.sh']:
            self.assertIn('fastdns-manage.sh',(ROOT/name).read_text(encoding='utf8'))
        self.assertIn('frimps-fastdns',(ROOT/'enable-frimps-services.sh').read_text())
        self.assertIn("'fastdns'",(ROOT/'service-control.py').read_text())

if __name__=='__main__':unittest.main()
