import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('migration',Path(__file__).resolve().parents[1]/'udpx-1707.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class TableValidation(unittest.TestCase):
    def test_only_exact_owned_policy_is_accepted(self):
        table={'nftables':[{'chain':dict(name='prerouting',type='nat',hook='prerouting',prio=-100,policy='accept')}]+[{'rule':{'expr':r}} for r in m.expected_rules('eth0')]}
        with patch.object(m.m,'run',return_value=subprocess.CompletedProcess([],0,json.dumps(table),'')):
            m.managed_table('eth0')
            with self.assertRaises(ValueError):m.managed_table('eth1')
            table['nftables'][-1]['rule']['expr'].append({'drop':None})
        with patch.object(m.m,'run',return_value=subprocess.CompletedProcess([],0,json.dumps(table),'')):
            with self.assertRaises(ValueError):m.managed_table('eth0')


class Migration(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.stack=contextlib.ExitStack();self.addCleanup(self.stack.close)
        for module,names in ((m,('MARKER','HELPER','ROUTES','BACKUPS','HEALTH')),(m.m,('UNIT_FILE','SCRIPT','STATE','KEY'))):
            for name in names:self.stack.enter_context(patch.object(module,name,self.root/name))
        self.stack.enter_context(patch.object(m.m,'BASE',self.root))
        self.stack.enter_context(patch.object(m,'ROOT',self.root))
        self.stack.enter_context(patch.object(m,'FILES',(m.MARKER,m.HELPER,m.ROUTES,m.HEALTH,m.m.UNIT_FILE,m.m.SCRIPT,m.m.STATE)))
        (self.root/'udp-routing.env').write_text('interface=eth0\n')
        (self.root/'udp-routing.sh').write_bytes(b'new renderer')
        (self.root/'udpx-relay.py').write_bytes(b'new dual relay')
        m.HELPER.write_bytes(b'old renderer');m.ROUTES.write_text('{"socksipRanges":["1195-3999"]}')
        m.HEALTH.write_text('check() {\n  echo old-guard;\n}\n')
        m.m.UNIT_FILE.write_text('--port 5455');m.m.SCRIPT.write_bytes(b'old relay');m.m.KEY.write_bytes(b'identity-stays')
        m.m.STATE.write_text(json.dumps(dict(schema=1,owner='eng-udpx',listen='192.0.2.1:5455',port=5455,publicKey='unchanged',unitSHA256=m.m.checks.sha(m.m.UNIT_FILE),scriptSHA256=m.m.checks.sha(m.m.SCRIPT))))
        self.before={p:p.read_bytes() for p in m.FILES if p.exists()}
        self.calls=[];self.fail=False
        def run(*args,**kwargs):
            self.calls.append(tuple(map(str,args)))
            if self.fail and args[:2]==('systemctl','start'):
                self.fail=False;raise subprocess.CalledProcessError(1,args)
            out='table ip frimps_v6_udp { }\n' if args[:3]==('nft','list','table') else ''
            if args[:2]==('systemctl','show'):out='123\n'
            if args[:2]==('ss','-Hlunp'):
                port=args[2].split(':')[-1]
                bound=('--port '+port) in m.m.UNIT_FILE.read_text() or ('--extra-port '+port) in m.m.UNIT_FILE.read_text()
                out=f'UNCONN 0 0 192.0.2.1:{port} 0.0.0.0:* users:(("python3",pid=123,fd=4))\n' if bound else ''
            return subprocess.CompletedProcess(args,0,out,'')
        self.stack.enter_context(patch.object(m.m,'run',side_effect=run))
        self.stack.enter_context(patch.object(m.m,'audit'))
        self.stack.enter_context(patch.object(m,'managed_table'))
        self.stack.enter_context(patch.object(m,'external_nat_check'))
        self.stack.enter_context(patch.object(m.socket,'socket'))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_activation_idempotent_and_rollback(self):
        m.activate();data=m.m.load();key=m.m.KEY.read_bytes()
        self.assertEqual(data['listeners'],['192.0.2.1:1707'])
        self.assertEqual(data['publicKey'],'unchanged')
        self.assertEqual(m.m.UNIT_FILE.read_text(),'--port 1707')
        self.assertFalse(m.m.owns_listener('192.0.2.1:5455'))
        self.calls.clear();m.activate()
        self.assertFalse(any(c[:2]==('systemctl','stop') for c in self.calls))
        m.rollback(data['migration1707Backup'])
        self.assertTrue(all(p.read_bytes()==body for p,body in self.before.items()))
        self.assertEqual(m.m.KEY.read_bytes(),key)
        self.assertFalse(m.MARKER.exists())
        self.assertFalse(any('frimps-openvpn-udp.service' in c for c in self.calls))
        self.calls.clear();m.rollback(data['migration1707Backup'])
        self.assertFalse(any(c[:2]==('systemctl','stop') for c in self.calls))

    def test_failed_restart_restores_all_owned_files(self):
        self.fail=True
        with self.assertRaises(subprocess.CalledProcessError):m.activate()
        self.assertTrue(all(p.read_bytes()==body for p,body in self.before.items()))
        self.assertFalse(m.MARKER.exists())

    def make_previous_dual_install(self):
        m.activate()
        data=m.m.load()
        m.m.UNIT_FILE.write_text('--port 5455 --extra-port 1707')
        data['listeners']=['192.0.2.1:1707','192.0.2.1:5455']
        data['unitSHA256']=m.m.checks.sha(m.m.UNIT_FILE)
        m.m.STATE.write_text(json.dumps(data))
        return {p:p.read_bytes() for p in m.FILES if p.exists()}

    def test_retire_dual_listener_and_rollback_preserves_reservation(self):
        old=self.make_previous_dual_install()
        key=m.m.KEY.read_bytes()
        m.activate()
        data=m.m.load()
        self.assertEqual(data['listeners'],['192.0.2.1:1707'])
        self.assertEqual(m.m.UNIT_FILE.read_text(),'--port 1707')
        self.assertFalse(m.m.owns_listener('192.0.2.1:5455'))
        self.assertEqual(m.m.KEY.read_bytes(),key)
        backup=data['migration1707Backup']
        meta=json.loads((Path(backup)/'transaction.json').read_text())
        self.assertTrue(meta['previousReserved'])
        m.rollback(backup)
        self.assertTrue(all(p.read_bytes()==body for p,body in old.items()))
        self.assertTrue(m.MARKER.exists())
        self.calls.clear();m.rollback(backup)
        self.assertFalse(any(c[:2]==('systemctl','stop') for c in self.calls))

    def test_failed_dual_retirement_restores_previous_dual_service(self):
        old=self.make_previous_dual_install()
        self.fail=True
        with self.assertRaises(subprocess.CalledProcessError):m.activate()
        self.assertTrue(all(p.read_bytes()==body for p,body in old.items()))
        self.assertTrue(m.MARKER.exists())

    def test_original_and_rollback_failures_are_reported(self):
        original=m.m.run
        def failing(*args,**kwargs):
            if args[:2]==('systemctl','start'):raise ValueError('fixture-start-failure')
            return original(*args,**kwargs)
        with patch.object(m.m,'run',side_effect=failing):
            with self.assertRaisesRegex(ValueError,'Activation failed:.*rollback also failed:.*backup retained:'):m.activate()

    def test_changed_identity_or_helper_blocks_rollback(self):
        m.activate();backup=m.m.load()['migration1707Backup']
        m.HELPER.write_bytes(b'foreign update')
        with self.assertRaises(ValueError):m.rollback(backup)
        self.assertTrue(m.MARKER.exists())

    def test_interrupted_migration_can_restore_owned_backup(self):
        m.activate();backup=m.m.load()['migration1707Backup']
        marker=json.loads(m.MARKER.read_text());marker['phase']='preparing';m.MARKER.write_text(json.dumps(marker))
        m.rollback(backup)
        self.assertTrue(all(p.read_bytes()==body for p,body in self.before.items()))


if __name__=='__main__':unittest.main()
