import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('slipstream_install', ROOT / 'slipstream-install.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SlipstreamInstallTest(unittest.TestCase):
    def test_real_shipped_archive_hashes_extract_and_reuse_then_detect_tampering(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(m, 'CACHE', Path(temp)):
            cache = m.verified_bundle()
            self.assertEqual(cache, m.verified_bundle())
            (cache / 'slipstream/slipstream-server').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'Cached prebuilt changed'):
                m.verified_bundle()
            self.assertEqual((cache / 'slipstream/slipstream-server').read_bytes(), b'changed')

    def test_bad_archive_hash_rejected_without_cache_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            assets = root / 'slipstream-prebuilt'
            assets.mkdir()
            pin = json.loads((ROOT / 'slipstream-prebuilt/pin.json').read_text())
            (assets / 'pin.json').write_text(json.dumps(pin))
            (assets / 'linux-amd64.zip').write_bytes(b'changed')
            native = types.SimpleNamespace(PIN=pin['commit'], PICO=pin['picoquicCommit'])
            with patch.object(m, 'ROOT', root), patch.object(m, 'module', return_value=native), patch.object(m, 'CACHE', root / 'cache'):
                with self.assertRaisesRegex(ValueError, 'archive checksum'):
                    m.verified_bundle()
                self.assertFalse((root / 'cache').exists())

    def test_zip_traversal_rejected_even_with_matching_archive_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            assets = root / 'slipstream-prebuilt'
            assets.mkdir()
            archive = assets / 'linux-amd64.zip'
            with zipfile.ZipFile(archive, 'w') as out:
                out.writestr('../escape', 'bad')
            pin = json.loads((ROOT / 'slipstream-prebuilt/pin.json').read_text())
            pin['archiveSHA256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
            (assets / 'pin.json').write_text(json.dumps(pin))
            native = types.SimpleNamespace(PIN=pin['commit'], PICO=pin['picoquicCommit'])
            with patch.object(m, 'ROOT', root), patch.object(m, 'module', return_value=native), patch.object(m, 'CACHE', root / 'cache'):
                with self.assertRaisesRegex(ValueError, 'entries'):
                    m.verified_bundle()
                self.assertFalse((root / 'escape').exists())

    def test_low_memory_without_swap_fails_before_install(self):
        with patch.object(Path, 'read_text', return_value='MemAvailable: 87000 kB\nSwapFree: 0 kB\n'):
            with self.assertRaisesRegex(ValueError, 'Too little'):
                m.memory_preflight()
        with patch.object(Path, 'read_text', return_value='MemAvailable: 87000 kB\nSwapFree: 2097152 kB\n'):
            m.memory_preflight()

    def test_existing_domain_mismatch_never_calls_external_command(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / 'state.json'
            state.write_text(json.dumps({'slipDomain': 'other.example.com'}))
            with patch.object(m, 'STATE', state), patch.object(m.subprocess, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'different domain'):
                    m.install(argparse.Namespace(domain='slip.example.com', slowdns_domain='ns.example.com'))
                run.assert_not_called()

    def test_existing_staged_identity_not_replaced_and_no_compiler_invoked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            candidate = root / 'candidate'
            candidate.mkdir()
            native = types.SimpleNamespace(domain=lambda x: x, load=lambda _: (candidate, {'domain': 'old.example.com', 'listen': '127.0.0.1:5300'}))
            with patch.object(m, 'STATE', root / 'absent'), patch.object(m, 'CANDIDATE', candidate), \
                 patch.object(m, 'module', return_value=native), patch.object(m, 'memory_preflight'), \
                 patch.object(m, 'verified_bundle', return_value=root), patch.object(m.subprocess, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'not overwritten'):
                    m.install(argparse.Namespace(domain='new.example.com', slowdns_domain='ns.example.com'))
                for call in run.call_args_list:
                    self.assertNotIn('cargo', str(call))
                    self.assertNotIn('rustc', str(call))
                    self.assertNotIn('dns-dispatch.py', str(call))


if __name__ == '__main__':
    unittest.main()
