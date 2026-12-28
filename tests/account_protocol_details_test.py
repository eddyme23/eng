import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('details',ROOT/'account-protocol-details.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class AccountProtocolDetailsTest(unittest.TestCase):
    def render(self,state,auth='password'):
        out=io.StringIO()
        with contextlib.redirect_stdout(out),patch.object(m,'status',return_value='Active'):
            m.details(state,'82.40.23.130','ns-ch.example.test',state/'server.pub',auth)
        return out.getvalue()
    def test_both_account_types_show_real_config_and_public_key_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);(state/'server.pub').write_text('a'*64)
            (state/'bhttp.env').write_text('BHTTP_PORTS="90 8180 8081"\n')
            (state/'bhttp2-state.json').write_text(json.dumps({'phase':'active','privateKey':'DO NOT PRINT'}))
            (state/'dns-dispatch-state.json').write_text(json.dumps({'phase':'active','slipDomain':'slip-ch.example.test','privateKey':'DO NOT PRINT'}))
            for auth in ['password','certificate']:
                text=self.render(state,auth)
                for expected in ['BHTTP v1','BHTTP v2','82.40.23.130:90, 8180, 8081','slip-ch.example.test','ns-ch.example.test','a'*64,'vaydns+tls://dns.google:853','vaydns+https://dns.google/dns-query']:
                    self.assertIn(expected,text)
                self.assertNotIn('Slipstream Gen:',text)
                self.assertNotIn('DO NOT PRINT',text)
                self.assertIn('Same SSH certificate bundle' if auth=='certificate' else 'Same SSH username and password',text)
    def test_missing_incomplete_and_single_port_are_not_advertised_as_installed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);(state/'bhttp.env').write_text('BHTTP_PORT=90\n')
            text=self.render(state)
            self.assertIn('BHTTP v2   : Not installed',text);self.assertIn('Slipstream : Not configured',text)
            (state/'bhttp2-state.json').write_text('{"phase":"preparing"}')
            self.assertIn('Setup incomplete',self.render(state))
    def test_env_is_parsed_without_shell_evaluation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'bhttp.env';path.write_text('BHTTP_PORTS="$(evil)"\n')
            self.assertEqual(m.ports(path),[])
    def test_password_and_certificate_paths_use_same_renderer(self):
        for name,auth in [('ssh-accounts.sh','password'),('certificate-details.sh','certificate')]:
            text=(ROOT/name).read_text(encoding='utf-8')
            self.assertIn('account-protocol-details.py',text);self.assertIn('--auth '+auth,text)

    def test_public_slipstream_pem_printed_for_both_account_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp);candidate=state/'candidate';candidate.mkdir()
            pem='-----BEGIN CERTIFICATE-----\nYWJjZA==\n-----END CERTIFICATE-----\n'
            (candidate/'server.pem').write_bytes(pem.encode())
            (candidate/'server.key').write_text('PRIVATE MUST NOT BE READ')
            (candidate/'config.json').write_text(json.dumps({'certificateSHA256':hashlib.sha256(pem.encode()).hexdigest()}))
            (state/'dns-dispatch-state.json').write_text(json.dumps({'phase':'active','slipDomain':'slip.example.test','candidate':str(candidate)}))
            for auth in ['password','certificate']:
                output=self.render(state,auth)
                self.assertIn(pem.strip(),output);self.assertIn('Copy the complete BEGIN/END CERTIFICATE block',output)
                self.assertNotIn('PRIVATE MUST NOT BE READ',output)
            (candidate/'server.pem').write_text(pem+'CHANGED')
            output=self.render(state)
            self.assertIn('unavailable or fingerprint mismatch',output);self.assertNotIn('BEGIN CERTIFICATE',output)

    def test_combined_public_and_private_pem_is_never_displayed(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate=Path(tmp);raw=b'-----BEGIN CERTIFICATE-----\nYWJjZA==\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n'
            (candidate/'server.pem').write_bytes(raw)
            (candidate/'config.json').write_text(json.dumps({'certificateSHA256':hashlib.sha256(raw).hexdigest()}))
            with self.assertRaisesRegex(ValueError,'only the public'):m.slipstream_certificate({'candidate':str(candidate)})

    def test_masterdns_and_icmp_gen_fields_for_both_account_types(self):
        pin = 'SHA256:' + 'A' * 43
        profiles = {
            'masterdns': dict(domain='master.example.test', encryptionMethod=5, encryptionKey='b'*32, sshHostKeyPin=pin, privateKey='NEVER PRINT', password='NEVER PRINT'),
            'icmp': dict(server='192.0.2.10', sshHostKeyPin=pin, privateKey='NEVER PRINT', password='NEVER PRINT')}
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            for kind in profiles:
                (state / (kind + '.json')).write_text('{}')
            for auth in ('password', 'certificate'):
                with patch.object(m, 'protocol_profile', side_effect=lambda kind, state: profiles[kind]):
                    text = self.render(state, auth)
                for value in ('MasterDNS Gen details [Active]', 'master.example.test', 'b'*32,
                              'ICMP + SSH Gen details [Active]', '192.0.2.10', pin,
                              '8.8.8.8:53 1.1.1.1:53', 'ICMP Echo (no TCP/UDP port)'):
                    self.assertIn(value, text)
                self.assertNotIn('NEVER PRINT', text)
                if auth == 'certificate':
                    self.assertIn('leave profile password empty', text)
                    self.assertNotIn('Same SSH username and password shown above', text)
                else:
                    self.assertIn('Same SSH username and password shown above', text)

    def test_unconfigured_services_never_export_and_bad_config_is_not_printed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            with patch.object(m, 'protocol_profile') as export:
                text = self.render(state)
                export.assert_not_called()
            self.assertIn('MasterDNS : Not configured', text)
            self.assertIn('ICMP + SSH : Not configured', text)
            for kind in ('masterdns', 'icmp'):
                (state / (kind + '.json')).write_text('{}')
            with patch.object(m, 'protocol_profile', side_effect=ValueError('MUST NOT DISCLOSE')):
                text = self.render(state)
            self.assertEqual(text.count('Gen details unavailable'), 2)
            self.assertNotIn('MUST NOT DISCLOSE', text)

    def test_profile_uses_manager_export_and_validates_copied_fields(self):
        pin = 'SHA256:' + 'A'*43
        profile = dict(domain='master.example.test', encryptionMethod=5, encryptionKey='c'*32, sshHostKeyPin=pin)
        def exporter():
            print(json.dumps({'genServerTemplate': {'MasterDnsProfile': json.dumps(profile)}}))
        module = types.SimpleNamespace(export=exporter, domain=lambda value: value)
        with patch.object(m, 'protocol_manager', return_value=module):
            self.assertEqual(m.protocol_profile('masterdns', Path('/fixture'))['encryptionKey'], 'c'*32)
            profile['encryptionKey'] = 'c'*64
            with self.assertRaises(ValueError):
                m.protocol_profile('masterdns', Path('/fixture'))
            profile['encryptionKey'] = 'c'*32
            profile['sshHostKeyPin'] = 'unverified'
            with self.assertRaises(ValueError):
                m.protocol_profile('masterdns', Path('/fixture'))

    def test_actual_masterdns_export_rejects_changed_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            key = state / 'masterdns.key'
            key.write_text('d'*32)
            (state / 'masterdns.json').write_text(json.dumps(dict(schema=1, owner='eng-masterdns', phase='active',
                domain='master.example.test', sshHostKeyPin='SHA256:'+'A'*43, installed={str(key): hashlib.sha256(key.read_bytes()).hexdigest()})))
            module = m.protocol_manager('masterdns', state)
            with patch.object(module, 'host_pin', return_value='SHA256:'+'A'*43), patch.object(m, 'protocol_manager', return_value=module):
                text = self.render(state)
                self.assertIn('Transport key : '+'d'*32, text)
                key.write_text('e'*32)
                text = self.render(state)
                self.assertIn('Gen details unavailable', text)
                self.assertNotIn('e'*32, text)

    def test_icmp_uses_configured_address_and_checks_actual_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / 'icmp.json').write_text(json.dumps(dict(schema=1, owner='eng-eic1', listen='192.0.2.10',
                sshHostKeyPin='SHA256:'+'A'*43, installed={})))
            module = m.protocol_manager('icmp', state)
            with patch.object(module, 'host_pin', return_value='SHA256:'+'A'*43), patch.object(m, 'protocol_manager', return_value=module):
                text = self.render(state)
                self.assertIn('Server IPv4   : 192.0.2.10', text)
            with patch.object(module, 'host_pin', return_value='SHA256:'+'B'*43), patch.object(m, 'protocol_manager', return_value=module):
                text = self.render(state)
                self.assertIn('Gen details unavailable', text)
                self.assertNotIn('SHA256:'+'B'*43, text)

if __name__=='__main__':unittest.main()
