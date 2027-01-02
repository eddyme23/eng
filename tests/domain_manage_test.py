import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('domains', Path(__file__).resolve().parents[1]/'domain-manage.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class MigrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.patch = patch.object(m, 'ROOT', self.root); self.patch.start(); self.addCleanup(self.patch.stop)
        self.write(m.STATE+'routes.json', '{"primaryDomain":"old.example.test","socksipRanges":["1195-1706"]}')
        self.write(m.STATE+'runtime.env','V6_STORED_CERT_FILE=/old.crt\nV6_STORED_KEY_FILE=/old.key\n')
        self.write(m.STATE+'service-options.env','V6_SLOWDNS_NS=ns.old.example.test\nV6_ZIVPN_PASSWORD=secret\n')
        self.write(m.UNITS+'frimps-slowdns.service','ExecStart=/etc/slowdns/sldns-server -privkey-file /etc/slowdns/server.key ns.old.example.test 127.0.0.1:22\n')
        self.write(m.UNITS+'frimps-v6-tlsmux.service','ExecStart=router -cert /old.crt -key /old.key\n')
        self.write('/etc/hysteria1/config.json','{"tls":{"certificate_path":"/old.crt","key_path":"/old.key"},"users":[{"auth_str":"old.example.test"}]}')
        self.write(m.STATE+'hysteria1-users.json','[{"password":"old.example.test"}]')
        self.write('/etc/slowdns/server.key','fixture-key')
        self.write('/etc/openvpn/clients/test.ovpn','remote old.example.test 1194\n<key>\nfixture-private\n</key>\n')
        self.write('/etc/wireguard/clients/test.conf','PrivateKey = fixture-private\nEndpoint = old.example.test:4000\n')
        self.write('/etc/hysteria2/clients/test.uri','hysteria2://user:old.example.test@old.example.test:443/?sni=old.example.test\n')
        disp={"slowDomain":"ns.old.example.test","slipDomain":"slip.old.example.test","candidate":"/var/lib/slip","protected":{},"installed":{}}
        self.write(m.STATE+'dns-dispatch-state.json',json.dumps(disp))
        self.write('/etc/frimps-dns-dispatch/config.json',json.dumps({'routes':[{'domain':disp['slowDomain'],'target':'127.0.0.1:5300'},{'domain':disp['slipDomain'],'target':'127.0.0.1:5301'},{'domain':'master.old.example.test','target':'127.0.0.1:5302'}]}))
        self.write(m.UNITS+'frimps-slowdns.service.d/50-dns-dispatch.conf','ExecStart=slow ns.old.example.test 127.0.0.1:22')
        self.write(m.UNITS+'frimps-slipstream.service','ExecStart=slip --domain slip.old.example.test')
        self.write('/var/lib/slip/config.json','{"domain":"slip.old.example.test"}')
        self.write(m.STATE+'masterdns.json','{"domain":"master.old.example.test","installed":{}}')
        self.write(m.STATE+'masterdns.toml','DOMAINS = ["master.old.example.test"]')
        for name in ('/etc/frimps-dns-dispatch/config.json',m.UNITS+'frimps-slipstream.service'):
            disp['installed'][name]=m.digest(m.path(name).read_bytes())
        name=m.UNITS+'frimps-slowdns.service'; disp['protected'][name]=m.digest(m.path(name).read_bytes())
        self.write(m.STATE+'dns-dispatch-state.json',json.dumps(disp))

    def write(self,name,data):
        p=m.path(name);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(data)

    def args(self,**kwargs):
        defaults=dict(primary=None,slow=None,slip=None,master=None,ip='192.0.2.10',cert=None,key=None,self_signed=False,cloudflare_credentials=None)
        defaults.update(kwargs);return argparse.Namespace(**defaults)

    def test_all_domains_and_rollback(self):
        with patch.object(m,'dns_check'),patch.object(m,'restart'),patch.object(m,'audit'),patch.object(m,'ensure_renewal'):
            changes,units=m.build_plan(self.args(primary='new.example.test',slow='ns.new.example.test',slip='slip.new.example.test',master='master.new.example.test',self_signed=True))
            self.assertIn('frimps-dns-dispatch.service',units)
            m.apply(changes,units)
            self.assertEqual(m.read_json(m.STATE+'routes.json')['primaryDomain'],'new.example.test')
            self.assertEqual(m.read_json('/etc/hysteria1/config.json')['users'][0]['auth_str'],'old.example.test')
            self.assertEqual(m.path('/etc/slowdns/server.key').read_text(),'fixture-key')
            self.assertIn('remote new.example.test 1194',m.path('/etc/openvpn/clients/test.ovpn').read_text())
            self.assertIn('Endpoint = new.example.test:4000',m.path('/etc/wireguard/clients/test.conf').read_text())
            self.assertIn('user:old.example.test@new.example.test:443/?sni=new.example.test',m.path('/etc/hysteria2/clients/test.uri').read_text())
            for record in ('protected','installed'):
                for name,digest in m.read_json(m.STATE+'dns-dispatch-state.json')[record].items():
                    self.assertEqual(m.digest(m.path(name).read_bytes()),digest)
            backup=next(m.path(m.BACKUPS).iterdir()); m.restore(backup)
            self.assertEqual(m.read_json(m.STATE+'routes.json')['primaryDomain'],'old.example.test')

    def test_simulated_cloudflare_and_certificate_mismatch(self):
        real_run=m.run
        def simulate(*args):
            if args[0]=='certbot':
                host=args[args.index('--cert-name')+1]
                target=m.path('/etc/letsencrypt/live/'+host);target.mkdir(parents=True)
                return real_run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host,'-keyout',str(target/'privkey.pem'),'-out',str(target/'fullchain.pem'))
            return real_run(*args)
        with patch.object(m,'dns_check'),patch.object(m,'run',side_effect=simulate),patch.object(m,'restart'),patch.object(m,'audit'),patch.object(m,'ensure_renewal'):
            changes,units=m.build_plan(self.args(primary='cf.example.test',cloudflare_credentials='/etc/cloudflare.ini'))
            m.apply(changes,units)
            runtime=m.env(m.STATE+'runtime.env')
            m.certificate(runtime['V6_STORED_CERT_FILE'],runtime['V6_STORED_KEY_FILE'],'cf.example.test')
            with self.assertRaises(ValueError):m.certificate(runtime['V6_STORED_CERT_FILE'],runtime['V6_STORED_KEY_FILE'],'wrong.example.test')
            self.assertEqual(m.read_json(m.STATE+'routes.json')['primaryDomain'],'cf.example.test')

    def test_reject_overlap(self):
        with patch.object(m,'dns_check'):
            with self.assertRaises(ValueError):m.build_plan(self.args(slow='slip.old.example.test'))

    def test_failed_audit_restores(self):
        with patch.object(m,'dns_check'),patch.object(m,'restart'),patch.object(m,'audit',side_effect=[RuntimeError('fixture fault'),None]):
            changes,units=m.build_plan(self.args(slow='ns.new.example.test'))
            with self.assertRaises(RuntimeError):m.apply(changes,units)
            self.assertIn('ns.old.example.test',m.path(m.UNITS+'frimps-slowdns.service').read_text())

if __name__=='__main__': unittest.main()
