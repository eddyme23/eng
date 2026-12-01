import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('slipstream_candidate', Path(__file__).resolve().parents[1] / 'slipstream-test.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SlipstreamCandidateTests(unittest.TestCase):
    def build(self, directory):
        for name in m.FILES:
            (directory / name).write_bytes(b'\x7fELFfixture-not-executable')
        manifest = {'commit': m.PIN, 'picoquicCommit': m.PICO,
                    'sha256': {name: m.digest(directory / name) for name in m.FILES}}
        (directory / 'build.json').write_text(json.dumps(manifest))
        return manifest

    def test_wrong_build_pin_and_tampered_binary_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            manifest = self.build(path)
            self.assertEqual(m.checked_build(path)[1], manifest)
            (path / m.FILES[0]).write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'changed'):
                m.checked_build(path)
            self.build(path)
            manifest['commit'] = 'latest'
            (path / 'build.json').write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'pins'):
                m.checked_build(path)

    def test_public_privileged_and_malformed_listeners_rejected(self):
        for value in ('0.0.0.0:5300', '192.0.2.1:5300', '127.0.0.1:53', '::1:5300', '127.0.0.1:70000'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                m.endpoint(value)
        self.assertEqual(m.endpoint('127.0.0.1:5300'), ('127.0.0.1', 5300))

    def test_domain_injection_and_invalid_dns_names_rejected(self):
        for value in ('x;reboot.example', 'x\n.example', '-a.example', 'a..example', 'a/' + 'b.example', 'x' * 64 + '.example'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                m.domain(value)
        self.assertEqual(m.domain('S-FR.Example.COM.'), 's-fr.example.com')

    def test_incomplete_identity_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / 'server.key').write_text('existing-private-key')
            with patch.object(m, 'execute') as execute, self.assertRaisesRegex(ValueError, 'Incomplete'):
                m.cert_pair(path)
            execute.assert_not_called()
            self.assertEqual((path / 'server.key').read_text(), 'existing-private-key')

    def test_mismatched_pair_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / 'server.key').write_text('private')
            (path / 'server.pem').write_text('public')
            with patch.object(m, 'execute', side_effect=['public-one', 'public-two']), self.assertRaisesRegex(ValueError, 'do not match'):
                m.cert_pair(path)

    def test_native_command_preserves_existing_openssh_no_fallback(self):
        config = {'domain': 's-fr.example.com', 'listen': '127.0.0.1:5300'}
        command = m.server_command(Path('/candidate'), config)
        self.assertEqual(command[command.index('--target-address') + 1], '127.0.0.1:22')
        self.assertEqual(command[command.index('--max-connections') + 1], '32')
        self.assertNotIn('--fallback', command)
        self.assertNotIn('--insecure', command)

    def test_prepare_never_overwrites_existing_stage(self):
        import argparse
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            build = path / 'build'
            build.mkdir()
            self.build(build)
            stage = path / 'stage'
            stage.mkdir()
            (stage / 'server.key').write_text('keep')
            args = argparse.Namespace(build=str(build), domain='s.example.com', listen='127.0.0.1:5300', directory=str(stage))
            with self.assertRaises(FileExistsError):
                m.prepare(args)
            self.assertEqual((stage / 'server.key').read_text(), 'keep')

    def test_successful_stage_and_export_do_not_export_private_key(self):
        import argparse
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            build = path / 'build'
            build.mkdir()
            self.build(build)
            stage = path / 'stage'
            def identity(directory):
                (directory / 'server.pem').write_text('PUBLIC CERT')
                (directory / 'server.key').write_text('SECRET PRIVATE KEY')
            args = argparse.Namespace(build=str(build), domain='s.example.com', listen='127.0.0.1:5300', directory=str(stage))
            with patch.object(m, 'cert_pair', side_effect=identity), contextlib.redirect_stdout(io.StringIO()):
                m.prepare(args)
            out = io.StringIO()
            with patch.object(m, 'cert_pair'), contextlib.redirect_stdout(out):
                m.export(args)
            data = json.loads(out.getvalue())
            self.assertEqual(data['serverCertificatePEM'], 'PUBLIC CERT')
            self.assertNotIn('SECRET', out.getvalue())
            self.assertEqual(data['resolverTransport'], 'udp')
            self.assertEqual(data['appMode'], 15)
            self.assertEqual(data['runtimeMode'], 92)
            profile = json.loads(data['genServerTemplate']['SlipstreamProfile'])
            self.assertEqual(profile['domain'], 's.example.com')
            self.assertEqual(profile['user'], '')
            self.assertEqual(profile['password'], '')
            self.assertEqual(data['genTweakTemplate']['SlipstreamResolverMode'], 'authoritative')
            self.assertNotIn('SSHAccountBundle', data['genServerTemplate'])
            self.assertTrue(data['templateOnly'])
            (stage / 'server.pem').write_text('CHANGED CERT')
            with patch.object(m, 'cert_pair'), self.assertRaisesRegex(ValueError, 'certificate changed'):
                m.load(stage)


if __name__ == '__main__':
    unittest.main()
