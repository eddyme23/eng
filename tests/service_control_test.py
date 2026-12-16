import importlib.util
from pathlib import Path
import re
import tempfile
import types
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('service_control',ROOT/'service-control.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class ServiceControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.state=self.root/'state';self.state.mkdir()
        self.units=self.root/'units';self.calls=[];self.active=True
        p=patch.object(m,'UNIT_DIR',self.units);p.start();self.addCleanup(p.stop)
        # Windows fixtures have a drive prefix; production remains Linux-only.
        p=patch.object(m.re,'fullmatch',return_value=True);p.start();self.addCleanup(p.stop)
        def run(*args,**kwargs):
            self.calls.append(args)
            rc=0
            if args[:2]==('systemctl','stop'):self.active=False
            if args[:3]==('systemctl','enable','--now'):self.active=True
            if args[:3]==('systemctl','is-active','--quiet'):rc=0 if self.active else 3
            return types.SimpleNamespace(returncode=rc,stdout='active' if self.active else 'inactive')
        p=patch.object(m,'run',side_effect=run);p.start();self.addCleanup(p.stop)
    def test_each_requested_service_stop_start_preserves_others(self):
        for key in ['hysteria1','slipstream','zivpn','udpcustom','bhttp1','bhttp2','masterdns','icmp']:
            self.calls.clear();self.active=True
            m.control('stop',key,self.state)
            unit=m.GROUPS[key][1];marker=self.state/'stopped-services'/unit
            self.assertTrue(marker.exists())
            dropin=self.units/(unit+'.d')/'95-eng-operator-stop.conf'
            self.assertIn('ConditionPathExists=!',dropin.read_text())
            self.assertEqual([c for c in self.calls if c[1]=='stop'],[('systemctl','stop',unit)])
            self.assertNotIn('ssh.service',str(self.calls));self.assertNotIn('frimps-slowdns.service',str(self.calls))
            m.control('start',key,self.state)
            self.assertFalse(marker.exists());self.assertFalse(dropin.exists())
            self.assertIn(('systemctl','enable','--now',unit),self.calls)
    def test_combined_frontend_stops_first_and_starts_last(self):
        (self.state/'bhttp2-state.json').write_text('{}')
        m.control('stop','bhttp',self.state)
        stops=[c[-1] for c in self.calls if c[1]=='stop']
        self.assertEqual(stops,['frimps-bhttp-mux.service','frimps-bhttp2.service','frimps-bhttp.service'])
        self.calls.clear();m.control('start','bhttp',self.state)
        self.assertEqual([c[-1] for c in self.calls if c[1]=='enable'],list(reversed(stops)))
    def test_foreign_dropin_refused(self):
        unit='zivpn.service';dropin=self.units/(unit+'.d')/'95-eng-operator-stop.conf'
        dropin.parent.mkdir(parents=True);dropin.write_text('foreign')
        with self.assertRaisesRegex(ValueError,'Unowned'):m.control('stop','zivpn',self.state)
        self.assertFalse(any(c[1]=='stop' for c in self.calls))
    def test_health_and_menu_refresh_honor_stop_intent(self):
        self.assertIn('stopped-services/$unit',(ROOT/'service-health-v6.sh').read_text(encoding='utf-8'))
        self.assertIn('stopped-services/$stopped_unit',(ROOT/'enable-frimps-services.sh').read_text(encoding='utf-8'))
    def test_unknown_service_rejected(self):
        with self.assertRaises(ValueError):m.control('stop','ssh',self.state)

    def test_inline_summary_reflects_start_stop_and_operator_intent(self):
        self.assertEqual(m.summary('slipstream',self.state),'Active')
        m.control('stop','slipstream',self.state)
        self.assertEqual(m.summary('slipstream',self.state),'Stopped by you')
        m.control('start','slipstream',self.state)
        self.assertEqual(m.summary('slipstream',self.state),'Active')

    def test_summary_missing_failed_and_partial_is_read_only(self):
        def missing(*args,**kwargs):return types.SimpleNamespace(returncode=1,stdout='')
        with patch.object(m,'run',side_effect=missing):self.assertEqual(m.summary('bhttp2',self.state),'Not installed')
        (self.state/'bhttp2-state.json').write_text('{}')
        for value,expected in [('failed','Failed'),('inactive','Stopped'),('activating','Starting'),('deactivating','Stopping')]:
            with patch.object(m,'run',return_value=types.SimpleNamespace(returncode=0,stdout=value)) as calls:
                self.assertEqual(m.summary('bhttp',self.state),expected)
                self.assertTrue(all(c.args[1] in ('cat','is-active') for c in calls.call_args_list))
        def partial(*args,**kwargs):
            return types.SimpleNamespace(returncode=0,stdout='active' if args[-1]=='frimps-bhttp.service' else 'inactive')
        with patch.object(m,'run',side_effect=partial):self.assertEqual(m.summary('bhttp',self.state),'Partly active')

if __name__=='__main__':unittest.main()
