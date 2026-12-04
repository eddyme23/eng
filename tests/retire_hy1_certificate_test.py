import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('retire',ROOT/'retire-hy1-certificate.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class RetireCertificateTest(unittest.TestCase):
    def test_owned_service_is_backed_up_removed_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);state=root/'etc/frimps-hy1-cert';state.mkdir(parents=True)
            binary=root/'usr/local/libexec/frimps-hy1-cert';binary.parent.mkdir(parents=True);binary.write_bytes(b'engine')
            (state/'settings.json').write_text(json.dumps({'owner':'eng-hy1-cert','binarySHA256':hashlib.sha256(b'engine').hexdigest()}))
            (state/'private').mkdir();(state/'private/key').write_text('secret')
            units=root/'etc/systemd/system';units.mkdir(parents=True)
            for unit in m.UNITS:
                marker='# ENG-HY1-CERT-HOP' if 'hop.' in unit else '# ENG-HY1-CERT'
                (units/unit).write_text(marker+'\n# StateDirectory=/etc/frimps-hy1-cert\n')
            password=root/'etc/hysteria1/config.json';password.parent.mkdir();password.write_text('legacy')
            with patch.object(m,'table_present',return_value=False),patch.object(m.shutil,'which',return_value='/usr/bin/nft'),patch.object(m,'run',return_value='') as calls:
                backup=m.retire(root=root)
                self.assertTrue((backup/'retired-files.tar.gz').exists())
                self.assertFalse(state.exists());self.assertFalse(binary.exists())
                self.assertEqual(password.read_text(),'legacy')
                self.assertIsNone(m.retire(root=root))
                self.assertEqual([c.args[0] for c in calls.call_args_list],[['systemctl','disable','--now',u] for u in m.UNITS]+[['systemctl','daemon-reload']])
    def test_foreign_unit_refused_before_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);units=root/'etc/systemd/system';units.mkdir(parents=True)
            (units/m.UNITS[0]).write_text('foreign')
            with patch.object(m,'run') as commands,self.assertRaisesRegex(ValueError,'unowned'):
                m.retire(root=root)
            commands.assert_not_called();self.assertTrue((units/m.UNITS[0]).exists())
    def test_foreign_table_refused(self):
        with patch.object(m.shutil,'which',return_value='nft'),patch.object(m,'run',side_effect=[json.dumps({'nftables':[{'table':{'family':'ip','name':m.TABLE}}]}),'table ip eng_hy1_cert_hop {}']):
            with self.assertRaisesRegex(ValueError,'unowned'):m.table_present()
    def test_only_retirement_references_remain(self):
        for name in ['menu-v6.sh','enable-frimps-services.sh','service-health-v6.sh','protocol-health-v6.sh','maintenance-v6.sh','README.md']:
            self.assertNotIn('hy1-cert',(ROOT/name).read_text(encoding='utf-8'))
        self.assertFalse((ROOT/'hy1cert').exists())
        self.assertTrue((ROOT/'hysteria1-accounts.sh').exists())

if __name__=='__main__':unittest.main()
