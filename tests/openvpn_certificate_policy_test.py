import datetime as dt
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('ovpn_policy',ROOT/'openvpn-auth-policy.py')
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)


class Policy(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.now=dt.datetime(2026,12,23,tzinfo=dt.timezone.utc)
        self.env=dict(tls_digest_sha256_0='ab'*32,tls_serial_hex_0='01:23',X509_0_CN='device-one')
        self.record=dict(fingerprint='ab'*32,serial='123',commonName='device-one',status='active',
                         notBefore='2026-12-22T00:00:00+00:00',notAfter='2026-12-24T00:00:00+00:00')
        self.store=self.root/'openvpn-certificates.json';self.write([self.record])
        self.credentials=self.root/'credentials';self.credentials.write_text('\n\n')

    def write(self,records):
        self.store.write_text(json.dumps(dict(schema=1,owner='eng-openvpn-certificates',certificates=records)))

    def test_certificate_only_and_normalization(self):
        self.assertTrue(p.authenticate(self.root,self.credentials,self.env,self.now))
        self.env['tls_digest_sha256_0']=':'.join(['AB']*32)
        self.assertTrue(p.authenticate(self.root,self.credentials,self.env,self.now))

    def test_anonymous_unknown_revoked_future_expired_and_identity_mismatch(self):
        mutations=[dict(status='revoked'),dict(notAfter=self.now.isoformat()),
                   dict(notBefore='2026-12-24T00:00:00+00:00'),dict(serial='124'),dict(commonName='other')]
        for mutation in mutations:
            self.write([dict(self.record,**mutation)])
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):p.authenticate(self.root,self.credentials,self.env,self.now)
        self.write([])
        with self.assertRaises(ValueError):p.authenticate(self.root,self.credentials,self.env,self.now)
        self.write([self.record])
        with self.assertRaises(ValueError):p.authenticate(self.root,self.credentials,{},self.now)
        self.write([self.record,self.record])
        with self.assertRaises(ValueError):p.authenticate(self.root,self.credentials,self.env,self.now)

    def test_password_branch_has_no_certificate_fallback(self):
        stored_hash = subprocess.check_output(
            ['openssl', 'passwd', '-6', '-salt', 'engtest', '-stdin'],
            input='correct\n', text=True,
        ).strip()
        users=[dict(name='shared',passwordHash=stored_hash,expiresAt='2026-12-23')]
        store=self.root/'openvpn-users.json';store.write_text(json.dumps(users))
        for env in ({},self.env):
            self.credentials.write_text('shared\ncorrect\n')
            self.assertTrue(p.authenticate(self.root,self.credentials,env,self.now))
            self.credentials.write_text('shared\nwrong\n')
            self.assertFalse(p.authenticate(self.root,self.credentials,env,self.now))
        users[0]['expiresAt']='2026-12-22';store.write_text(json.dumps(users))
        self.credentials.write_text('shared\ncorrect\n')
        self.assertFalse(p.authenticate(self.root,self.credentials,self.env,self.now))

    def test_password_only_rejects_empty_credentials_and_disabled_hash(self):
        self.credentials.write_text('')
        self.assertFalse(p.authenticate(
            self.root, self.credentials, self.env, self.now, password_only=True))
        self.assertFalse(p.password_matches('whatever', '*0'))

    def test_password_connect_clears_stale_certificate_tuple(self):
        env=dict(self.env,trusted_ip='127.0.0.1',trusted_port='12345',ifconfig_pool_remote_ip='10.9.0.2')
        with patch.object(p,'certificate',return_value=self.record):p.connected(self.root,env)
        path,_=p.session_path(self.root,env)
        self.assertTrue(path.exists())
        password_env={k:v for k,v in env.items() if not k.startswith(('tls_','X509_'))}
        p.connected(self.root,password_env)
        self.assertFalse(path.exists())


if __name__=='__main__':unittest.main()
