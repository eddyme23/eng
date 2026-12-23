import base64
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlparse, parse_qs, unquote

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('eng_xray', ROOT / 'xray-manager.py')
x = importlib.util.module_from_spec(spec)
spec.loader.exec_module(x)
SETTINGS = dict(domain='direct.example.test', reality=dict(domain='reality.example.test',
                serverName='www.microsoft.com', target='www.microsoft.com:443',
                privateKey='A' * 43, publicKey='B' * 43, shortId='abcd1234'))
SETTINGS['shadowsocks'] = dict(port=8388, serverKey=base64.b64encode(b'server-test-key!').decode())
USERS = {p: [dict(name='customer', expiresAt='2099-01-01', uuid='11111111-1111-4111-8111-111111111111',
                  password='testing-only')] for p in x.PROTOCOLS}
USERS['shadowsocks'][0]['password'] = base64.b64encode(b'client-test-key!').decode()


class XrayManagerTest(unittest.TestCase):
    def test_legacy_reality_prefix_exports_main_domain_without_changing_security(self):
        settings = copy.deepcopy(SETTINGS)
        settings['domain'] = settings['tlsDomain'] = 'fr.vpnguruz.store'
        settings['reality']['domain'] = 'reality.fr.vpnguruz.store'
        before = copy.deepcopy(settings)
        link = next(uri for uri in x.links(settings, 'vless', USERS['vless'][0]) if 'security=reality' in uri)
        self.assertEqual('fr.vpnguruz.store', urlparse(link).hostname)
        query = parse_qs(urlparse(link).query)
        self.assertEqual([settings['reality']['serverName']], query['sni'])
        self.assertEqual([settings['reality']['publicKey']], query['pbk'])
        self.assertEqual([settings['reality']['shortId']], query['sid'])
        self.assertEqual(before, settings)

    def test_reinstall_migrates_only_legacy_reality_address(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            settings = copy.deepcopy(SETTINGS)
            settings['reality']['domain'] = 'reality.' + settings['domain']
            x.atomic(state / 'xray-settings.json', settings)
            x.atomic(state / 'xray-users.json', USERS)
            with patch.dict(os.environ, V6_STATE_DIR=folder), patch.object(x.os, 'geteuid', return_value=0, create=True), \
                    patch.object(x, 'locked', return_value=contextlib.nullcontext()), patch.object(x, 'render'), \
                    patch('sys.argv', ['xray-manager.py', 'init']):
                x.main()
            expected = copy.deepcopy(settings)
            expected['reality']['domain'] = settings['domain']
            self.assertEqual(expected, x.load(state / 'xray-settings.json'))
            self.assertEqual(USERS, x.load(state / 'xray-users.json'))

    def test_all_transports_are_loopback_and_expired_users_excluded(self):
        users = copy.deepcopy(USERS)
        for rows in users.values():
            rows.append(dict(rows[0], name='expired', expiresAt='2000-01-01'))
        config = x.configuration(SETTINGS, users)
        self.assertEqual(len(config['inbounds']), 11)
        for inbound in config['inbounds']:
            native = inbound['protocol'] == 'shadowsocks'
            self.assertEqual(inbound['listen'], '0.0.0.0' if native else '127.0.0.1')
            self.assertEqual([u['email'] for u in inbound['settings']['users' if native else 'clients']], ['customer'])
        reality = next(i for i in config['inbounds'] if i['tag'] == 'vless-reality')
        self.assertEqual(reality['settings']['clients'][0]['flow'], 'xtls-rprx-vision')
        self.assertEqual(len({i['port'] for i in config['inbounds']}), 11)

    def test_links_match_paths_tls_and_credentials(self):
        for protocol, count in [('vless', 5), ('vmess', 3), ('trojan', 2)]:
            links = list(x.links(SETTINGS, protocol, USERS[protocol][0]))
            self.assertEqual(len(links), count)
            for link in links:
                if protocol == 'vmess':
                    data = json.loads(base64.b64decode(link[8:]))
                    self.assertEqual(data['aid'], '0')
                    self.assertEqual(data['net'], 'grpc' if data['path'].endswith('-grpc') else 'ws' if data['path'].endswith('-ws') else 'httpupgrade')
                    self.assertEqual((data['tls'], data['port']), ('tls', '443'))
                else:
                    uri = urlparse(link)
                    q = parse_qs(uri.query)
                    if protocol == 'trojan':
                        self.assertEqual(uri.port, 443)
                        self.assertEqual(q['security'], ['tls'])
                    if q['security'] == ['reality']:
                        self.assertEqual(q['sni'], ['www.microsoft.com'])
                        self.assertEqual(uri.hostname, 'reality.example.test')
                    else:
                        self.assertEqual((q['security'], uri.port), (['tls'], 443))

    def test_http_exports_use_certificate_hostname(self):
        settings = dict(SETTINGS, tlsDomain='tls.example.test')
        links = list(x.links(settings, 'vless', USERS['vless'][0]))
        for link in links[:-1]:
            uri = urlparse(link)
            self.assertEqual(uri.hostname, 'tls.example.test')
            self.assertEqual(parse_qs(uri.query)['sni'], ['tls.example.test'])

    def test_display_separates_links_without_changing_uri_lines(self):
        for protocol in x.PROTOCOLS:
            raw = list(x.links(SETTINGS, protocol, USERS[protocol][0]))
            output = x.display_links(SETTINGS, protocol, USERS[protocol][0])
            copied = [line for line in output.splitlines() if line.startswith(('vless://', 'vmess://', 'trojan://', 'ss://'))]
            self.assertCountEqual(copied, raw)
            self.assertEqual(output.count('\n\n'), len(raw) - 1)
            self.assertTrue(output.startswith('[01] ' + protocol.upper()))

    def test_vless_display_recommends_direct_http_and_compatibility_choices(self):
        output = x.display_links(SETTINGS, 'vless', USERS['vless'][0])
        blocks = output.split('\n\n')
        expected = [('tcp', 'reality'), ('xhttp', 'tls'), ('ws', 'tls')]
        for block, (network, security) in zip(blocks, expected):
            uri = urlparse(block.splitlines()[1])
            query = parse_qs(uri.query)
            self.assertEqual(query['type'], [network])
            self.assertEqual(query['security'], [security])
        self.assertIn('Recommended direct', blocks[0])
        self.assertIn('Preferred HTTP transport', blocks[1])
        self.assertIn('Compatibility fallback', blocks[2])
        self.assertEqual(len(blocks), len(list(x.links(SETTINGS, 'vless', USERS['vless'][0]))))

    def test_reality_address_update_preserves_authentication_and_needs_no_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            x.atomic(state / 'xray-settings.json', SETTINGS)
            x.atomic(state / 'xray-users.json', USERS)
            with patch.object(x.subprocess, 'run') as run:
                x.set_reality_address(state, 'fr.vpnguruz.store')
                run.assert_not_called()
            expected = copy.deepcopy(SETTINGS)
            expected['reality']['domain'] = 'fr.vpnguruz.store'
            self.assertEqual(x.load(state / 'xray-settings.json'), expected)
            self.assertEqual(x.accounts_at(state), USERS)
            link = list(x.links(expected, 'vless', USERS['vless'][0]))[-1]
            self.assertEqual(urlparse(link).hostname, 'fr.vpnguruz.store')
            self.assertEqual(parse_qs(urlparse(link).query)['sni'], [SETTINGS['reality']['serverName']])
            with self.assertRaises(ValueError):
                x.set_reality_address(state, '')

    def test_reality_address_cli_dispatches_without_touching_services(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            x.atomic(state / 'xray-settings.json', SETTINGS)
            output = io.StringIO()
            with patch.dict(os.environ, V6_STATE_DIR=folder), patch.object(x.os, 'geteuid', return_value=0, create=True), \
                    patch.object(x, 'locked', return_value=contextlib.nullcontext()), \
                    patch('sys.argv', ['xray-manager.py', 'reality-address', '--reality-domain', 'fr.vpnguruz.store']), \
                    patch.object(x.subprocess, 'run') as run, contextlib.redirect_stdout(output):
                x.main()
            run.assert_not_called()
            self.assertIn('fr.vpnguruz.store:443', output.getvalue())
            self.assertNotIn(SETTINGS['reality']['privateKey'], output.getvalue())

    def test_grpc_is_tls_only_with_service_name_and_h2(self):
        for protocol in ['vless', 'vmess', 'trojan']:
            output = list(x.links(SETTINGS, protocol, USERS[protocol][0]))
            if protocol == 'vmess':
                data = next(d for d in [json.loads(base64.b64decode(link[8:])) for link in output] if d['net'] == 'grpc')
                self.assertEqual((data['port'], data['tls'], data['path'], data['alpn']), ('443', 'tls', 'vmess-grpc', 'h2'))
                self.assertEqual(SETTINGS['domain'], data['host'])  # VMess JSON maps host to gRPC authority.
            else:
                parsed = [(urlparse(link), parse_qs(urlparse(link).query)) for link in output]
                uri, query = next((uri, query) for uri, query in parsed if query.get('type') == ['grpc'])
                self.assertEqual(uri.port, 443)
                self.assertEqual(query['serviceName'], [protocol + '-grpc'])
                self.assertEqual(query['alpn'], ['h2'])
                self.assertEqual(query['authority'], [SETTINGS['domain']])
                self.assertNotIn('path', query)
                self.assertNotIn('host', query)

    def test_grpc_authority_uses_tls_domain_instead_of_ntls_alias(self):
        settings = dict(SETTINGS, tlsDomain='tls.example.test')
        for protocol in ('vless', 'vmess', 'trojan'):
            output = list(x.links(settings, protocol, USERS[protocol][0]))
            if protocol == 'vmess':
                data = next(d for d in (json.loads(base64.b64decode(link[8:])) for link in output) if d['net'] == 'grpc')
                self.assertEqual(data['host'], 'tls.example.test')
                self.assertEqual(data['sni'], 'tls.example.test')
            else:
                uri = next(urlparse(link) for link in output if 'type=grpc' in link)
                query = parse_qs(uri.query)
                self.assertEqual(query['authority'], ['tls.example.test'])
                self.assertEqual(query['sni'], ['tls.example.test'])
                self.assertEqual(uri.hostname, 'tls.example.test')

    def test_shadowsocks_link_and_empty_account_set_cannot_fall_back_to_server_key(self):
        link, = x.links(SETTINGS, 'shadowsocks', USERS['shadowsocks'][0])
        uri = urlparse(link)
        self.assertEqual(uri.scheme, 'ss')
        self.assertEqual(uri.port, 8388)
        self.assertEqual(unquote(uri.username), x.SS_METHOD + ':' + SETTINGS['shadowsocks']['serverKey'] + ':' + USERS['shadowsocks'][0]['password'])
        users = copy.deepcopy(USERS)
        users['shadowsocks'] = []
        self.assertFalse(any(i['protocol'] == 'shadowsocks' for i in x.configuration(SETTINGS, users)['inbounds']))
        users['shadowsocks'] = [dict(USERS['shadowsocks'][0], expiresAt='2000-01-01')]
        self.assertFalse(any(i['protocol'] == 'shadowsocks' for i in x.configuration(SETTINGS, users)['inbounds']))

    def test_legacy_account_store_is_normalized_without_changing_existing_ids(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            old = {p: USERS[p] for p in ['vless', 'vmess', 'trojan']}
            x.atomic(state / 'xray-users.json', old)
            normalized = x.accounts_at(state)
            self.assertEqual(normalized['shadowsocks'], [])
            self.assertEqual({p: normalized[p] for p in old}, old)

    def test_gateway_overlay_preserves_routes_and_is_idempotent(self):
        haproxy = 'frontend public_tcp_443\n    bind :443\n    default_backend main_tls_router\nbackend main_tls_router\n    server tls 127.0.0.1:9443\n'
        first = x.overlay_haproxy(haproxy, SETTINGS)
        self.assertIn('req.ssl_sni -i www.microsoft.com', first)
        self.assertNotIn('req.ssl_sni -i reality.example.test', first)
        self.assertIn('default_backend main_tls_router', first)
        self.assertEqual(x.overlay_haproxy(first, SETTINGS).strip(), first.strip())
        nginx = 'server {\n    server_name direct.example.test;\n    location = /openvpn { }\n}\n' * 2
        first = x.overlay_nginx(nginx)
        self.assertEqual(first.count('location ^~ /vless-xhttp/'), 2)
        self.assertEqual(first.count('location = /openvpn'), 2)
        self.assertEqual(x.overlay_nginx(first), first)
        self.assertIn('proxy_request_buffering off', first)

    def test_unrecognized_configs_are_not_replaced(self):
        with self.assertRaises(ValueError):
            x.overlay_haproxy('unknown', SETTINGS)
        with self.assertRaises(ValueError):
            x.overlay_nginx('unknown')

    def test_backend_metadata_preserves_existing_routes_without_secrets(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            x.atomic(state / 'xray-settings.json', SETTINGS)
            existing = dict(transport='plain-http', path='/openvpn', backend='openvpn-websocket:10081')
            x.atomic(state / 'backends.json', {'version': 2, 'publicRoutes': [existing]})
            x.metadata(state)
            first = x.load(state / 'backends.json')
            x.metadata(state)
            self.assertEqual(x.load(state / 'backends.json'), first)
            self.assertEqual(first['publicRoutes'][0], existing)
            xray_routes = first['publicRoutes'][1:]
            self.assertEqual(len(xray_routes), len(x.TRANSPORTS))
            self.assertTrue(all(route['publicPort'] == 443 for route in xray_routes))
            self.assertNotIn('privateKey', (state / 'backends.json').read_text())

    def test_upgrade_and_rerender_keep_existing_ssh_and_openvpn_routes(self):
        import re
        routing = (ROOT / 'render-routing.sh').read_text(encoding='utf-8')
        haproxy = re.search(r'haproxy-443.cfg" <<EOF\n(.*?)\nEOF', routing, re.S)[1]
        haproxy += '\n# Existing dedicated SSH target\n# 127.0.0.1:2222\n'
        nginx = re.search(r'nginx-main-tls.conf" <<EOF\n(.*?)\nEOF', routing, re.S)[1]
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            x.atomic(state / 'xray-settings.json', SETTINGS)
            x.atomic(state / 'haproxy-443.cfg', haproxy)
            x.atomic(state / 'nginx-main-tls.conf', nginx)
            x.decorate(state)
            once = [(state / f).read_text() for f in ['haproxy-443.cfg', 'nginx-main-tls.conf']]
            x.decorate(state)
            twice = [(state / f).read_text() for f in ['haproxy-443.cfg', 'nginx-main-tls.conf']]
            self.assertEqual([v.strip() for v in once], [v.strip() for v in twice])
            for port in [80, 443, 8080, 8880, 2082, 2086]:
                self.assertIn('bind :' + str(port) + '\n', twice[0])
            self.assertIn('# 127.0.0.1:2222', twice[0])
            self.assertIn('server ssh_http_gateway 127.0.0.1:3102', twice[0])
            self.assertEqual(twice[1].count('location = /openvpn'), 2)
            self.assertEqual(twice[1].count('location = / {'), 2)

    def test_failed_account_restart_restores_credentials_and_config(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            x.atomic(state / 'xray-users.json', USERS)
            x.atomic(state / 'xray-settings.json', SETTINGS)
            x.atomic(state / 'xray.json', {'old': True})
            with patch.object(x, 'validate_config'), patch.object(x.subprocess, 'run', side_effect=[
                    subprocess.CalledProcessError(1, 'systemctl'), subprocess.CompletedProcess([], 0)]):
                with self.assertRaises(subprocess.CalledProcessError):
                    x.change(state, 'unused', 'vless', 'renew', 'customer', 90)
            self.assertEqual(x.load(state / 'xray-users.json'), USERS)
            self.assertEqual(x.load(state / 'xray.json'), {'old': True})

    def test_lifecycle_preserves_uuid_and_separates_protocol_accounts(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            x.atomic(state / 'xray-users.json', USERS)
            x.atomic(state / 'xray-settings.json', SETTINGS)
            x.atomic(state / 'xray.json', {})
            with patch.object(x, 'validate_config'), patch.object(x.subprocess, 'run'):
                x.change(state, 'unused', 'vless', 'renew', 'customer', 90)
                self.assertEqual(x.accounts_at(state)['vless'][0]['uuid'], USERS['vless'][0]['uuid'])
                x.change(state, 'unused', 'vless', 'delete', 'customer')
                self.assertEqual(x.accounts_at(state)['vless'], [])
                self.assertEqual(x.accounts_at(state)['vmess'], USERS['vmess'])
                x.change(state, 'unused', 'vless', 'create', 'customer', 90)
                self.assertNotEqual(x.accounts_at(state)['vless'][0]['uuid'], USERS['vless'][0]['uuid'])
                x.change(state, 'unused', 'shadowsocks', 'renew', 'customer', 90)
                self.assertEqual(x.accounts_at(state)['shadowsocks'][0]['password'], USERS['shadowsocks'][0]['password'])
                x.change(state, 'unused', 'shadowsocks', 'delete', 'customer')
                x.change(state, 'unused', 'shadowsocks', 'create', 'customer', 90)
                self.assertEqual(len(base64.b64decode(x.accounts_at(state)['shadowsocks'][0]['password'])), 16)

    def test_expiry_and_invalid_requests(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            users = copy.deepcopy(USERS)
            users['vmess'][0]['expiresAt'] = '2000-01-01'
            x.atomic(state / 'xray-users.json', users)
            x.atomic(state / 'xray-settings.json', SETTINGS)
            x.atomic(state / 'xray.json', {})
            with patch.object(x, 'validate_config'), patch.object(x.subprocess, 'run'):
                x.change(state, 'unused', 'vless', 'cleanup')
                self.assertEqual(x.accounts_at(state)['vmess'], [])
                self.assertEqual(x.accounts_at(state)['vless'], USERS['vless'])
                for name, days in [('../root', 30), ('valid', 0), ('valid', 10000)]:
                    with self.assertRaises(ValueError):
                        x.change(state, 'unused', 'vless', 'create', name, days)

    @unittest.skipUnless(os.environ.get('XRAY_TEST_BINARY'), 'set XRAY_TEST_BINARY for real core validation')
    def test_real_core_accepts_generated_configuration(self):
        binary = os.environ['XRAY_TEST_BINARY']
        settings = copy.deepcopy(SETTINGS)
        output = subprocess.check_output([binary, 'x25519'], text=True)
        fields = dict(line.split(':', 1) for line in output.splitlines() if ':' in line)
        settings['reality']['privateKey'] = fields['PrivateKey'].strip()
        with tempfile.TemporaryDirectory() as folder:
            x.validate_config(binary, x.configuration(settings, USERS), folder)

    @unittest.skipUnless(os.environ.get('XRAY_TEST_BINARY'), 'set XRAY_TEST_BINARY for real core initialization')
    def test_real_core_initialization_and_reinstall_preserve_identity(self):
        binary = os.environ['XRAY_TEST_BINARY']
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            x.atomic(state / 'routes.json', {'primaryDomain': 'tls.example.test'})
            argv = ['xray-manager.py', 'init', '--binary', binary, '--domain', 'direct.example.test']
            with patch.dict(os.environ, V6_STATE_DIR=folder), patch.object(x.os, 'geteuid', return_value=0, create=True), \
                    patch.object(x, 'locked', return_value=contextlib.nullcontext()), patch('sys.argv', argv):
                x.main()
                first = x.load(state / 'xray-settings.json')
                x.atomic(state / 'xray-users.json', USERS)
            with patch.dict(os.environ, V6_STATE_DIR=folder), patch.object(x.os, 'geteuid', return_value=0, create=True), \
                    patch.object(x, 'locked', return_value=contextlib.nullcontext()), patch('sys.argv', argv):
                x.main()
            self.assertEqual(x.load(state / 'xray-settings.json'), first)
            self.assertEqual(x.load(state / 'xray-users.json'), USERS)
            self.assertEqual(first['domain'], 'direct.example.test')
            self.assertEqual(first['tlsDomain'], 'tls.example.test')
            self.assertEqual(first['reality']['domain'], 'direct.example.test')
            self.assertEqual(len(x.load(state / 'xray-routes.json')), 6)
            with patch.dict(os.environ, V6_STATE_DIR=folder), patch.object(x.os, 'geteuid', return_value=0, create=True), \
                    patch.object(x, 'locked', return_value=contextlib.nullcontext()), \
                    patch('sys.argv', argv + ['--reality-domain', 'new.example.test']):
                x.main()
            updated = x.load(state / 'xray-settings.json')
            expected = copy.deepcopy(first)
            expected['reality']['domain'] = 'new.example.test'
            self.assertEqual(updated, expected)
            self.assertEqual(x.accounts_at(state), USERS)


if __name__ == '__main__':
    unittest.main()
