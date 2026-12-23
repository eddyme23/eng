import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('ovpn_manager',ROOT/'openvpn-certificates.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BASE=re.search(r"frimps-tcp.conf <<'EOF'\n(.*?)\nEOF",(ROOT/'openvpn-install.sh').read_text(),re.S).group(1)+'\n'


class Manager(unittest.TestCase):
    def test_fresh_installer_enables_both_auth_modes_before_dependents(self):
        source=(ROOT/'install-frimps.sh').read_text()
        base=source.index('bash "$script_dir/openvpn-install.sh"')
        enable=source.index('bash "$script_dir/openvpn-certificates.sh" enable')
        dependent=source.index('bash "$script_dir/udpx-manage.sh" install')
        self.assertLess(base,enable);self.assertLess(enable,dependent)
        self.assertIn('frimps-openvpn-certificates.timer',source)
        self.assertIn('"$script_dir/openvpn-certificates.sh" audit',(ROOT/'postflight-v6.sh').read_text())
        menu=(ROOT/'menu-v6.sh').read_text(encoding='utf-8')
        self.assertIn("item 11 'OpenVPN certificate accounts'",menu)
        self.assertIn('create "$account" "$validity"',menu)

    def test_render_keeps_password_policy_and_requires_valid_optional_certificate(self):
        for kind in ('tcp','udp'):
            text=m.render(BASE,kind)
            for directive in ('verify-client-cert optional','auth-user-pass-optional','remote-cert-tls client',
                              'duplicate-cn','username-as-common-name','keepalive 10 60'):
                self.assertIn(directive,text)
            self.assertIn(str(m.HOOK)+' --instance '+kind+' auth',text)
            self.assertIn(str(m.HOOK)+' --instance '+kind+' tls',text)
            self.assertIn(str(m.SOCKETS[kind])+' unix',text)
            self.assertNotIn('verify-client-cert none',text)
            with self.assertRaises(ValueError):m.render(text,kind)
        for custom in ('management /tmp/other unix','tls-verify /unknown','auth-user-pass-optional'):
            with self.assertRaises(ValueError):m.render(BASE+custom+'\n','udp')

    def test_enable_failure_restores_exact_password_configs(self):
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            root=Path(tmp)
            for name in ('STATE','REGISTRY','MANAGED','PKI','EASYRSA','CLIENTS','HOOK','RUNTIME_MANAGER','TIMER','SWEEP','BACKUPS','CRL'):
                stack.enter_context(patch.object(m,name,root/name))
            m.PKI.mkdir();(m.PKI/'ca.crt').write_text('fixture')
            m.EASYRSA.write_text('fixture')
            configs={k:root/(k+'.conf') for k in ('udp','tcp')}
            for path in configs.values():path.write_text(BASE)
            stack.enter_context(patch.object(m,'CONFIGS',configs))
            stack.enter_context(patch.object(m,'SOCKETS',{k:root/(k+'.socket') for k in configs}))
            stack.enter_context(patch.object(m,'crl'))
            stack.enter_context(patch.object(m,'audit',side_effect=ValueError('fixture validation failure')))
            calls=[]
            def command(*args,**kwargs):calls.append(args);return subprocess.CompletedProcess(args,0,'','')
            stack.enter_context(patch.object(m,'run',side_effect=command))
            with self.assertRaisesRegex(ValueError,'fixture validation failure'):m.enable()
            self.assertTrue(all(path.read_text()==BASE for path in configs.values()))
            self.assertFalse(m.MANAGED.exists());self.assertFalse(m.HOOK.exists())
            self.assertFalse(m.TIMER.exists());self.assertFalse(m.SWEEP.exists())
            self.assertTrue(m.REGISTRY.exists())
            self.assertFalse(any('frimps-udpx.service' in command for command in calls))

    def test_delete_revokes_and_disconnects_before_removing_files(self):
        identity='engcert-'+'a'*32
        for failure in (False,True):
            with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
                root=Path(tmp)
                for name in ('STATE','REGISTRY','CLIENTS','PKI'):
                    stack.enter_context(patch.object(m,name,root/name))
                record=dict(id=identity,fingerprint='abc',serial='ab12',status='active')
                m.save(m.REGISTRY,dict(schema=1,owner='eng-openvpn-certificates',certificates=[record,dict(id='other',fingerprint='other',status='active')]))
                files=[m.CLIENTS/(identity+'.key'),m.CLIENTS/(identity+'.crt'),m.PKI/'private'/(identity+'.key'),m.PKI/'reqs'/(identity+'.req')]
                public=m.PKI/'issued'/(identity+'.crt')
                archives=m.PKI/'revoked'
                files.extend([archives/'private_by_serial'/'00AB12.key',archives/'reqs_by_serial'/'AB12.req'])
                other=archives/'private_by_serial'/'AB13.key'
                for path in files+[public,other]:path.parent.mkdir(parents=True,exist_ok=True);path.write_text('fixture')
                def revoke(name):
                    self.assertEqual(name,identity)
                    self.assertTrue(all(p.exists() for p in files))
                    if failure:raise ValueError('active disconnect failed')
                stack.enter_context(patch.object(m,'revoke',side_effect=revoke))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                if failure:
                    with self.assertRaisesRegex(ValueError,'disconnect failed'):m.delete(identity)
                    self.assertTrue(all(p.exists() for p in files))
                    self.assertEqual(len(m.registry()['certificates']),2)
                else:
                    m.delete(identity)
                    self.assertTrue(all(not p.exists() for p in files))
                    self.assertTrue(public.exists())
                    self.assertTrue(other.exists())
                    self.assertEqual([r['id'] for r in m.registry()['certificates']],['other'])

    def test_targeted_kill_uses_client_id_not_empty_or_shared_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);sessions=root/'openvpn-certificate-sessions';sessions.mkdir()
            (sessions/'one.json').write_text(json.dumps(dict(fingerprint='abc',peer='127.0.0.1:1234',
                virtualAddress='10.9.0.2',connectedAt='2026-12-23T00:00:00+00:00')))
            header='HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tConnected Since (time_t)\tClient ID\n'
            epoch=1797984000
            # Compute rather than rely on a hard-coded date conversion.
            import datetime as dt
            epoch=int(dt.datetime(2026,12,23,tzinfo=dt.timezone.utc).timestamp())
            first=header+f'CLIENT_LIST\tUNDEF\t127.0.0.1:1234\t10.9.0.2\t{epoch}\t7\nEND\n'
            responses=iter([first,'SUCCESS: client killed\n',header+'END\n'])
            with patch.object(m,'STATE',root),patch.object(m,'SOCKETS',{'udp':root/'socket'}),patch.object(m,'management',side_effect=lambda *_:next(responses)) as command:
                m.disconnect(dict(fingerprint='abc'))
                self.assertEqual(command.call_args_list[1].args[1],'client-kill 7')


if __name__=='__main__':unittest.main()
