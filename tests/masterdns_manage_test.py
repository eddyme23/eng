"""Run with Python unittest; temporary fake host, never alters real service state."""
import argparse
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('masterdns', ROOT / 'masterdns-manage.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Contract(unittest.TestCase):
    def test_host_pin_retries_transient_keyscan_failure_and_stays_fail_closed(self):
        failure = subprocess.CalledProcessError(1, ['ssh-keyscan'])
        success = subprocess.CompletedProcess([], 0, stdout='127.0.0.1 ssh-ed25519 AQID\n')
        with patch.object(m.d, 'run', side_effect=[failure, success]) as run, patch.object(m.time, 'sleep') as sleep:
            self.assertTrue(m.host_pin().startswith('SHA256:'))
            self.assertEqual(run.call_count, 2)
            sleep.assert_called_once_with(1)
        with patch.object(m.d, 'run', side_effect=failure) as run, patch.object(m.time, 'sleep'):
            with self.assertRaises(subprocess.CalledProcessError):
                m.host_pin()
            self.assertEqual(run.call_count, 3)

    def test_profile_and_key_convention(self):
        self.assertEqual(m.domain('Md.Example.test.'), 'md.example.test')
        for bad in ('a', '-a.example', 'a..example', 'a/' + 'x' * 100):
            with self.assertRaises(ValueError):
                m.domain(bad)
        for bad in ('a' * 64, 'a' * 31, 'g' * 32, 'é' * 32):
            with self.assertRaises(ValueError):
                m.transport_key(bad)
        self.assertEqual(m.transport_key('a' * 32), 'a' * 32)
        cfg = m.server_config('md.example.test', '/secret/key')
        for setting in ('PROTOCOL_TYPE = "TCP"', 'FORWARD_PORT = 22', 'UDP_PORT = 15354',
                        'FALLBACK = ""', 'DATA_ENCRYPTION_METHOD = 5'):
            self.assertIn(setting, cfg)
        self.assertNotIn('SOCKS5', cfg)
        client = m.client_config('md.example.test', 'a' * 32, 12345)
        self.assertIn('LOCAL_DNS_ENABLED = false', client)
        self.assertNotIn('password', client.lower())

    def test_unit_uses_readonly_credentials_and_no_public_bind(self):
        text = m.unit_text()
        for setting in ('DynamicUser=yes', 'LoadCredential=transport.key:',
                        'LoadCredential=server.toml:', '-config ${CREDENTIALS_DIRECTORY}/server.toml', 'ProtectSystem=strict',
                        'CapabilityBoundingSet=\n', 'GOMEMLIMIT=192MiB'):
            self.assertIn(setting, text)
        self.assertNotIn('CAP_NET_ADMIN', text)
        self.assertNotIn('CAP_NET_BIND_SERVICE', text)


class Transactions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        for module, names in ((m, ('STATE', 'UNIT', 'BINARY', 'CLIENT', 'KEY', 'CONFIG', 'BACKUPS')),
                              (m.d, ('STATE', 'CONFIG', 'BINARY'))):
            for name in names:
                path = self.root / ('md' if module is m else 'dispatch') / name
                path.parent.mkdir(parents=True, exist_ok=True)
                self.stack.enter_context(patch.object(module, name, path))
        self.stack.enter_context(patch.object(m, 'FILES', (m.STATE, m.UNIT, m.BINARY, m.CLIENT, m.KEY,
                                                           m.CONFIG, m.d.CONFIG, m.d.BINARY, m.d.STATE)))
        self.config = dict(listen='192.0.2.1:53', routes=[
            dict(domain='ns.example.test', target='127.0.0.1:15353'),
            dict(domain='slip.example.test', target='127.0.0.1:5300')])
        m.d.CONFIG.write_text(json.dumps(self.config))
        m.d.BINARY.write_bytes(b'original-router')
        m.d.STATE.write_text(json.dumps(dict(protected={'identity': 'unchanged'}, listen='192.0.2.1:53',
            installed={str(p): m.d.sha(p) for p in (m.d.CONFIG, m.d.BINARY)})))
        self.before = {p: p.read_bytes() for p in (m.d.CONFIG, m.d.BINARY, m.d.STATE)}
        self.build = self.root / 'build'
        self.build.mkdir()
        for name in ('masterdns-server', 'masterdns-client', 'frimps-dns-dispatch'):
            (self.build / name).write_bytes(name.encode())
        self.calls = []
        def run(*args, **kwargs):
            self.calls.append(tuple(map(str, args)))
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')
        self.stack.enter_context(patch.object(m.d, 'run', side_effect=run))
        self.stack.enter_context(patch.object(m.d, 'protected', return_value={'identity': 'unchanged'}))
        self.stack.enter_context(patch.object(m.d, 'unchanged'))
        self.stack.enter_context(patch.object(m.d, 'free'))
        self.stack.enter_context(patch.object(m.d, 'wait_owned'))
        def audit(record, **kwargs):
            for name, digest in record['installed'].items():
                self.assertEqual(m.d.sha(Path(name)), digest)
        self.stack.enter_context(patch.object(m.d, 'audit_record', side_effect=audit))
        self.stack.enter_context(patch.object(m, 'bundled_build', return_value=self.build))
        self.stack.enter_context(patch.object(m, 'host_pin', return_value='SHA256:' + 'A' * 43))
        self.probe = self.stack.enter_context(patch.object(m, 'probe'))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.args = argparse.Namespace(domain='md.example.test')

    def assert_restored(self):
        for path, body in self.before.items():
            self.assertEqual(path.read_bytes(), body)
        for path in (m.STATE, m.UNIT, m.BINARY, m.CLIENT, m.KEY, m.CONFIG):
            self.assertFalse(path.exists())
        # Only the shared frontend and NEW backend may be stopped/restarted.
        mutations = [c for c in self.calls if c[:2] in (('systemctl', 'stop'), ('systemctl', 'restart'))]
        self.assertFalse(any('frimps-slowdns.service' in c or 'frimps-slipstream.service' in c for c in mutations))

    def test_install_idempotence_export_and_rollback(self):
        m.install(self.args)
        key = m.KEY.read_bytes()
        self.assertEqual(len(key), 32)
        self.assertEqual(json.loads(m.d.CONFIG.read_text())['routes'][:2], self.config['routes'])
        self.assertIn('LoadCredential=transport.key:', m.UNIT.read_text())
        self.assertIn('MemoryMax=256M', m.UNIT.read_text())
        before = list(self.calls)
        m.install(self.args)
        self.assertEqual(m.KEY.read_bytes(), key)
        self.assertFalse(any(c[:2] in (('systemctl', 'restart'), ('systemctl', 'enable')) for c in self.calls[len(before):]))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            m.export()
        export = json.loads(output.getvalue())
        self.assertEqual((export['appMode'], export['runtimeMode'], export['family']), (17, 94, 'masterdns'))
        profile = json.loads(export['genServerTemplate']['MasterDnsProfile'])
        self.assertEqual(profile['encryptionKey'], key.decode())
        self.assertEqual(profile['password'], '')
        backup = m.record()['backup']
        m.rollback(backup)
        self.assert_restored()
        calls = list(self.calls)
        m.rollback(backup)
        self.assertEqual(self.calls, calls)

    def test_private_failure_restores_prior_state(self):
        self.probe.side_effect = ValueError('private probe failed')
        with self.assertRaises(ValueError):
            m.install(self.args)
        self.assert_restored()

    def test_public_failure_restores_prior_state(self):
        self.probe.side_effect = [None, ValueError('public probe failed')]
        with self.assertRaises(ValueError):
            m.install(self.args)
        self.assert_restored()

    def test_reject_overlap_before_mutation(self):
        with self.assertRaises(ValueError):
            m.install(argparse.Namespace(domain='child.ns.example.test'))
        self.assertEqual(m.d.CONFIG.read_bytes(), self.before[m.d.CONFIG])
        self.assertFalse(m.STATE.exists())

    def test_changed_managed_file_blocks_rollback(self):
        m.install(self.args)
        backup = m.record()['backup']
        m.KEY.write_text('b' * 32)
        with self.assertRaises(ValueError):
            m.rollback(backup)
        self.assertTrue(m.STATE.exists())


if __name__ == '__main__':
    unittest.main()
