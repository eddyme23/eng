import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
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
                for expected in ['BHTTP v1','BHTTP v2','82.40.23.130:90, 8180, 8081','slip-ch.example.test','ns-ch.example.test','a'*64,'dns-dispatch.sh export','vaydns+tls://dns.google:853']:
                    self.assertIn(expected,text)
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

if __name__=='__main__':unittest.main()
