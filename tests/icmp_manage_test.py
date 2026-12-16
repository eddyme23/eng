import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('icmp_manager', Path(__file__).resolve().parents[1] / 'icmp-manage.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Manager(unittest.TestCase):
    def test_service_capability_boundary(self):
        unit = m.unit_text('192.0.2.1')
        self.assertIn('AmbientCapabilities=CAP_NET_RAW', unit)
        self.assertIn('CapabilityBoundingSet=CAP_NET_RAW', unit)
        self.assertNotIn('CAP_NET_ADMIN', unit)
        self.assertNotIn('sysctl', unit)
        self.assertIn('DynamicUser=yes', unit)
        self.assertIn('--listen 192.0.2.1', unit)

    def test_export_and_changed_pin(self):
        data = dict(listen='192.0.2.1', sshHostKeyPin='SHA256:' + 'A' * 43)
        output = io.StringIO()
        with patch.object(m, 'load', return_value=data), patch.object(m, 'host_pin', return_value=data['sshHostKeyPin']), contextlib.redirect_stdout(output):
            m.export()
        export = json.loads(output.getvalue())
        self.assertEqual((export['family'], export['appMode'], export['runtimeMode']), ('icmp', 18, 95))
        profile = json.loads(export['genServerTemplate']['IcmpProfile'])
        self.assertEqual(set(profile), {'server', 'sshHostKeyPin', 'user', 'password'})
        self.assertEqual(profile['password'], '')
        with patch.object(m, 'load', return_value=data), patch.object(m, 'host_pin', return_value='SHA256:changed'):
            with self.assertRaises(ValueError):
                m.export()

    def test_remove_refuses_changed_files(self):
        with tempfile.TemporaryDirectory() as folder:
            state, binary = Path(folder) / 'state', Path(folder) / 'binary'
            binary.write_bytes(b'original')
            state.write_text(json.dumps(dict(owner='eng-eic1', schema=1, installed={str(binary): m.sha(binary)})))
            binary.write_bytes(b'changed')
            with patch.object(m, 'STATE', state), patch.object(m, 'run') as run:
                with self.assertRaises(ValueError):
                    m.remove()
                run.assert_not_called()

    def transaction(self, stack, root):
        for name in ('STATE', 'BINARY', 'UNIT', 'BACKUPS'):
            stack.enter_context(patch.object(m, name, root / name))
        stack.enter_context(patch.object(m, 'ROOT', root))
        m.BINARY.write_bytes(b'previous-server')
        m.UNIT.write_text('owned-unit')
        data = dict(schema=1, owner='eng-eic1', listen='192.0.2.1', sshHostKeyPin='SHA256:test',
                    installed={str(p): m.sha(p) for p in (m.BINARY, m.UNIT)})
        m.STATE.write_text(json.dumps(data))
        (root / 'icmp-stream.py').write_bytes(b'new-server')
        stack.enter_context(patch.object(m, 'host_pin', return_value='SHA256:test'))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        return {p: p.read_bytes() for p in (m.STATE, m.BINARY, m.UNIT)}

    def test_update_idempotence_rollback(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
            before = self.transaction(stack, Path(folder))
            calls = []
            stack.enter_context(patch.object(m, 'run', side_effect=lambda *args: calls.append(args)))
            m.update()
            backup = m.load()['updateBackup']
            self.assertEqual(m.BINARY.read_bytes(), b'new-server')
            calls.clear()
            m.update()
            self.assertFalse(any(c[1] in ('stop', 'start') for c in calls))
            m.restore_update(backup)
            self.assertTrue(all(p.read_bytes() == body for p, body in before.items()))
            calls.clear()
            m.restore_update(backup)
            self.assertEqual(calls, [])

    def test_failed_update_restores_previous_files(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
            before = self.transaction(stack, Path(folder))
            failed = [False]
            def run(*args):
                if args[:2] == ('systemctl', 'start') and not failed[0]:
                    failed[0] = True
                    raise subprocess.CalledProcessError(1, args)
            stack.enter_context(patch.object(m, 'run', side_effect=run))
            with self.assertRaises(subprocess.CalledProcessError):
                m.update()
            self.assertTrue(all(p.read_bytes() == body for p, body in before.items()))


if __name__ == '__main__':
    unittest.main()
