import argparse
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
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

    def test_delegation_uses_parent_authority_for_all_tunnels(self):
        for domain in ('ns-es.example.test', 'slip-es.example.test', 'master-es.example.test'):
            with self.subTest(domain=domain):
                def dns(*args):
                    if args[-2:] == ('NS', 'example.test'):
                        return 'howard.authority.test.'
                    if '@howard.authority.test' in args:
                        self.assertIn('+norecurse', args)
                        self.assertIn(domain, args)
                        return f'{domain}. 300 IN NS es.example.test.'
                    if args[-2:] == ('A', 'es.example.test'):
                        return '145.225.85.199'
                    self.fail(f'unexpected DNS query: {args}')
                with patch.object(m, 'run', side_effect=dns):
                    m.dns_check(domain, '145.225.85.199', True)

    def test_delegation_parent_search_and_unrelated_owner(self):
        domain = 'ns-es.region.example.test'
        def dns(*args):
            if args[-2:] == ('NS', 'region.example.test'):
                return ''
            if args[-2:] == ('NS', 'example.test'):
                return 'first.authority.test.\nsecond.authority.test.'
            if '@first.authority.test' in args:
                return 'example.test. 300 IN NS different.example.test.'
            if '@second.authority.test' in args:
                return f'{domain}. 300 IN NS es.example.test.'
            self.fail(f'unexpected DNS query: {args}')
        with patch.object(m, 'run', side_effect=dns):
            self.assertEqual(m.delegated_nameservers(domain), ['es.example.test'])

    def test_delegation_rejects_wrong_ip_and_missing_record(self):
        domain = 'ns-es.example.test'
        for reply in (f'{domain}. 300 IN NS wrong.example.test.',
                      'example.test. 300 IN NS parent.example.test.', ''):
            with self.subTest(reply=reply):
                def dns(*args):
                    if args[-2:] == ('NS', 'example.test'):
                        return 'howard.authority.test.'
                    if '@howard.authority.test' in args:
                        return reply
                    if args[-2:] == ('A', 'wrong.example.test'):
                        return '192.0.2.10'
                    self.fail(f'unexpected DNS query: {args}')
                with patch.object(m, 'run', side_effect=dns):
                    with self.assertRaisesRegex(ValueError, 'DNS does not resolve/delegate'):
                        m.dns_check(domain, '145.225.85.199', True)

    def test_primary_dns_check_remains_direct_a_lookup(self):
        with patch.object(m, 'run', return_value='145.225.85.199') as dns:
            m.dns_check('es.example.test', '145.225.85.199')
            dns.assert_called_once_with('dig', '+short', 'A', 'es.example.test')

    def test_failed_audit_restores(self):
        with patch.object(m,'dns_check'),patch.object(m,'restart'),patch.object(m,'audit',side_effect=[RuntimeError('fixture fault'),None]):
            changes,units=m.build_plan(self.args(slow='ns.new.example.test'))
            with self.assertRaises(RuntimeError):m.apply(changes,units)
            self.assertIn('ns.old.example.test',m.path(m.UNITS+'frimps-slowdns.service').read_text())

    def verify_with_tlsmux(self, cert, key, host, old_audit_fails=False):
        binary = Path('/usr/local/libexec/frimps-v6-tlsmux')
        if not binary.is_file():
            self.skipTest('installed ENG TLS multiplexer required')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        address = f'127.0.0.1:{port}'
        process = subprocess.Popen([str(binary), '-listen', address, '-cert', str(m.path(cert)),
                                    '-key', str(m.path(key))], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                if process.poll() is not None:
                    self.fail('temporary TLS multiplexer exited')
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail('temporary TLS multiplexer did not become ready')
            if old_audit_fails:
                with self.assertRaises(subprocess.CalledProcessError):
                    m.run('timeout', '15', 'openssl', 's_client', '-connect', address,
                          '-servername', host, '-verify_hostname', host, '-verify_return_error',
                          '-CAfile', str(m.path(cert)), '-brief')
            m.verify_tls_listener(cert, host, address)
            with self.assertRaisesRegex(ValueError, 'TLS verification failed'):
                m.verify_tls_listener(cert, 'wrong.example.test', address)
        finally:
            process.terminate()
            process.wait(timeout=5)

    def test_tls_audit_self_signed(self):
        host = 'self.example.test'
        cert, key = m.prepare_certificate(self.args(self_signed=True), host)
        self.assertEqual(m.tls_trust_file(cert), str(m.path(cert)))
        self.verify_with_tlsmux(cert, key, host)

    def test_tls_audit_issued_certificate_uses_system_root(self):
        host = 'issued.example.test'
        root = self.root / 'root.pem'
        root_key = self.root / 'root.key'
        m.run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
              '-nodes', '-days', '1', '-subj', '/CN=Fixture root', '-addext',
              'basicConstraints=critical,CA:TRUE', '-keyout', str(root_key), '-out', str(root))
        self.write('/intermediate.ext', 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n')
        self.write('/leaf.ext', f'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{host}\n')
        for name, parent, subject in [('intermediate', 'root', 'Fixture intermediate'), ('leaf', 'intermediate', host)]:
            key = self.root / (name + '.key')
            csr = self.root / (name + '.csr')
            m.run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                  '-nodes', '-subj', '/CN='+subject, '-keyout', str(key), '-out', str(csr))
            m.run('openssl', 'x509', '-req', '-in', str(csr), '-CA', str(self.root / (parent + '.pem')),
                  '-CAkey', str(self.root / (parent + '.key')), '-CAcreateserial', '-days', '1',
                  '-extfile', str(self.root / (name + '.ext')), '-out', str(self.root / (name + '.pem')))
        self.write('/etc/ssl/certs/ca-certificates.crt', root.read_text())
        cert = '/fullchain.pem'
        self.write(cert, (self.root / 'leaf.pem').read_text() + (self.root / 'intermediate.pem').read_text())
        self.assertEqual(m.tls_trust_file(cert), str(m.path('/etc/ssl/certs/ca-certificates.crt')))
        self.verify_with_tlsmux(cert, '/leaf.key', host, old_audit_fails=True)

if __name__=='__main__': unittest.main()
