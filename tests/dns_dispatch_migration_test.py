import argparse
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch
from contextlib import ExitStack, redirect_stdout, redirect_stderr
import io

spec = importlib.util.spec_from_file_location('dns_dispatch', Path(__file__).resolve().parents[1] / 'dns-dispatch.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
SLOW = '[Service]\nEnvironment=FRIMPS_SLOWDNS_MTU=1232\nExecStart=/etc/slowdns/sldns-server -mtu ${FRIMPS_SLOWDNS_MTU} -udp 192.0.2.4:53 -privkey-file /etc/slowdns/server.key ns.example.com 127.0.0.1:22\n'


class MigrationTests(unittest.TestCase):
    def test_slipstream_retries_only_missing_banner(self):
        class MissingSSHBanner(ValueError):
            pass

        for outcomes, delays in (([MissingSSHBanner(), None], [2]),
                                 ([MissingSSHBanner()] * 4, [2, 5, 10]),
                                 ([ValueError('bad pin')], [])):
            with patch.object(m, 'mod') as module, patch.object(m.time, 'sleep') as sleep:
                module.return_value.MissingSSHBanner = MissingSSHBanner
                module.return_value.probe.side_effect = outcomes
                if outcomes[-1] is None:
                    m.probe_slipstream('/fixture')
                else:
                    with self.assertRaises(type(outcomes[-1])):
                        m.probe_slipstream('/fixture')
                self.assertEqual([call.args[0] for call in sleep.call_args_list], delays)

    def test_cutover_retries_missing_ssh_banner_but_fails_on_persistent_error(self):
        class MissingSSHBanner(ValueError):
            pass

        error = RuntimeError('missing banner')
        error.__cause__ = MissingSSHBanner()
        record = dict(listen='192.0.2.4:53', slowDomain='ns.example.com', candidate='/fixture')
        for outcomes, succeeds in (([error, None], True), ([error] * 3, False),
                                   ([RuntimeError('bad config')], False)):
            with self.subTest(succeeds=succeeds, attempts=len(outcomes)), ExitStack() as stack:
                probe = stack.enter_context(patch.object(m, 'mod'))
                modules = {
                    'slowdns-audit-check': types.SimpleNamespace(verified_client=lambda: '/client'),
                    'dnstt-probe': types.SimpleNamespace(MissingSSHBanner=MissingSSHBanner),
                    'slipstream-test': types.SimpleNamespace(),
                }
                from unittest.mock import Mock
                modules['dnstt-probe'].probe = Mock(side_effect=outcomes)
                modules['slipstream-test'].probe = Mock()
                probe.side_effect = modules.__getitem__
                stack.enter_context(patch.object(m.time, 'sleep'))
                stack.enter_context(redirect_stderr(io.StringIO()))
                if succeeds:
                    m.encrypted_checks(record)
                    modules['slipstream-test'].probe.assert_called_once()
                else:
                    with self.assertRaises(RuntimeError):
                        m.encrypted_checks(record)
                    modules['slipstream-test'].probe.assert_not_called()
                self.assertEqual(modules['dnstt-probe'].probe.call_count, len(outcomes))

    def test_dns_reservation_coexists_with_udpx1707(self):
        for ports in ('53, 443, 1194, 4000','53, 443, 1194, 4000, 1707','53, 443, 1194, 1707, 4000'):
            self.assertTrue(m.reserves_dns('udp dport { '+ports+' } accept'))
        for ports in ('443, 1194, 1707, 4000','53, 443, 1194, 4000, 9999','1-65535','53, alias'):
            self.assertFalse(m.reserves_dns('udp dport { '+ports+' } accept'))

    def test_listener_only_replacement_preserves_identity_mtu_backend(self):
        record = m.parse_slow(SLOW)
        self.assertEqual(record['privateExec'], record['exec'].replace('192.0.2.4:53', '127.0.0.1:15353'))
        self.assertIn('${FRIMPS_SLOWDNS_MTU}', record['privateExec'])
        self.assertTrue(record['privateExec'].endswith('/etc/slowdns/server.key ns.example.com 127.0.0.1:22'))

    def test_unknown_unit_overrides_or_wildcard_fail_closed(self):
        for text in (SLOW + 'ExecStart=other\n', SLOW.replace('192.0.2.4', '0.0.0.0'),
                     SLOW.replace('127.0.0.1:22', '127.0.0.1:143'), SLOW.replace('/etc/slowdns/server.key', '/other.key')):
            with self.subTest(text=text), self.assertRaises(ValueError):
                m.parse_slow(text)

    def environment(self, stack, path):
        for name in ('STATE', 'CONFIG', 'DROPIN', 'UNIT', 'SLIPUNIT', 'BINARY'):
            value = path / name.lower() / 'config.json' if name == 'CONFIG' else path / name.lower()
            stack.enter_context(patch.object(m, name, value))
        stack.enter_context(patch.object(m, 'BACKUPS', path / 'backups'))
        candidate = path / 'candidate'
        candidate.mkdir()
        binary = path / 'dispatcher-built'
        binary.write_bytes(b'\x7fELFfixture')
        cfg = {'domain': 'slip.example.com', 'listen': '127.0.0.1:5300'}
        native = types.SimpleNamespace(load=lambda _: (candidate, cfg), probe=lambda _: None,
                                       domain=lambda x: x.lower(), server_command=lambda *_: ['/candidate/slipstream-server'])
        stack.enter_context(patch.object(m, 'mod', return_value=native))
        stack.enter_context(patch.object(m, 'protected', return_value={'base-unit': 'fixed', 'key': 'fixed', 'mtu': 'fixed'}))
        stack.enter_context(patch.object(m, 'wait_owned'))
        stack.enter_context(patch.object(m, 'free'))
        calls = []
        def command(*args, **kwargs):
            calls.append(args)
            if args[:2] == ('systemctl', 'cat') and args[2] != 'frimps-slowdns.service':
                return subprocess.CompletedProcess(args, 1, '', 'not installed')
            output = SLOW if args[:3] == ('systemctl', 'cat', 'frimps-slowdns.service') else ''
            if args[:2] == ('nft', 'list'):
                output = 'iifname "eth0" udp dport { 53, 443, 1194, 4000 } accept'
            return subprocess.CompletedProcess(args, 0, output, '')
        stack.enter_context(patch.object(m, 'run', side_effect=command))
        stack.enter_context(redirect_stdout(io.StringIO()))
        stack.enter_context(redirect_stderr(io.StringIO()))
        return argparse.Namespace(candidate=str(candidate), dispatcher=str(binary), dispatcher_sha256=m.sha(binary)), calls, cfg

    def test_apply_and_idempotent_second_apply(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            args, calls, _ = self.environment(stack, Path(temp))
            stack.enter_context(patch.object(m, 'encrypted_checks'))
            m.apply(args)
            self.assertTrue(m.STATE.exists())
            self.assertIn('127.0.0.1:15353', m.DROPIN.read_text())
            self.assertEqual([a for a in calls if a[:2] == ('systemctl', 'restart')], [('systemctl', 'restart', 'frimps-slowdns.service')])
            calls.clear()
            m.apply(args)
            self.assertFalse(any('restart' in a or 'enable' in a for a in calls))

    def test_failed_public_stream_restores_original_listener_and_removes_only_owned_files(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            path = Path(temp)
            unrelated = path / 'unrelated-firewall'
            unrelated.write_text('keep')
            args, calls, _ = self.environment(stack, path)
            stack.enter_context(patch.object(m, 'encrypted_checks', side_effect=ValueError('probe failed')))
            with self.assertRaisesRegex(ValueError, 'probe failed'):
                m.apply(args)
            self.assertFalse(m.STATE.exists())
            self.assertFalse(m.DROPIN.exists())
            self.assertFalse(m.UNIT.exists())
            self.assertEqual(unrelated.read_text(), 'keep')
            self.assertEqual(sum(a == ('systemctl', 'restart', 'frimps-slowdns.service') for a in calls), 2)
            self.assertFalse(any(a[0] in ('iptables', 'nft') and 'list' not in a for a in calls))

    def test_rollback_and_repeat_rollback(self):
        import json
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            args, calls, _ = self.environment(stack, Path(temp))
            stack.enter_context(patch.object(m, 'encrypted_checks'))
            m.apply(args)
            backup = json.loads(m.STATE.read_text())['backup']
            m.rollback(backup)
            self.assertFalse(m.STATE.exists())
            calls.clear()
            m.rollback(backup)
            self.assertFalse(any('restart' in a or 'disable' in a for a in calls))

    def test_modified_owned_file_blocks_rollback_before_service_stop(self):
        import json
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            args, calls, _ = self.environment(stack, Path(temp))
            stack.enter_context(patch.object(m, 'encrypted_checks'))
            m.apply(args)
            backup = json.loads(m.STATE.read_text())['backup']
            m.UNIT.write_text('modified')
            calls.clear()
            with self.assertRaisesRegex(ValueError, 'changed'):
                m.rollback(backup)
            self.assertFalse(any('disable' in a for a in calls))

    def test_overlapping_domains_and_wrong_dispatcher_hash_do_not_mutate(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            args, calls, cfg = self.environment(stack, Path(temp))
            cfg['domain'] = 'child.ns.example.com'
            with self.assertRaisesRegex(ValueError, 'non-overlapping'):
                m.apply(args)
            cfg['domain'] = 'slip.example.com'
            args.dispatcher_sha256 = 'wrong'
            with self.assertRaisesRegex(ValueError, 'checksum'):
                m.apply(args)
            self.assertFalse(m.STATE.exists())
            self.assertFalse(any('restart' in a or 'enable' in a for a in calls))

    def test_boot_units_have_capability_and_ordering_without_net_admin(self):
        unit = m.dispatcher_unit()
        self.assertIn('After=network-online.target frimps-v6-udp-routing.service frimps-slowdns.service frimps-slipstream.service', unit)
        self.assertIn('DynamicUser=yes', unit)
        self.assertIn('AmbientCapabilities=CAP_NET_BIND_SERVICE', unit)
        self.assertNotIn('CAP_NET_ADMIN', unit)
        self.assertNotIn('Requires=frimps-slipstream', unit)

    def test_interrupted_marker_can_be_rolled_back_with_missing_planned_file(self):
        import json
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            args, _, _ = self.environment(stack, Path(temp))
            stack.enter_context(patch.object(m, 'encrypted_checks'))
            m.apply(args)
            record = json.loads(m.STATE.read_text())
            record['phase'] = 'preparing'
            m.STATE.write_text(json.dumps(record))
            m.DROPIN.unlink()
            with self.assertRaisesRegex(ValueError, 'Interrupted migration'):
                m.apply(args)
            m.rollback(record['backup'])
            self.assertFalse(m.STATE.exists())

    def test_disabled_slowdns_preflight_never_creates_state(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            args, _, _ = self.environment(stack, Path(temp))
            original = m.run
            def disabled(*command, **kwargs):
                if command[:2] == ('systemctl', 'is-enabled'):
                    raise subprocess.CalledProcessError(1, command)
                return original(*command, **kwargs)
            stack.enter_context(patch.object(m, 'run', side_effect=disabled))
            with self.assertRaises(subprocess.CalledProcessError):
                m.apply(args)
            self.assertFalse(m.STATE.exists())


if __name__ == '__main__':
    unittest.main()
