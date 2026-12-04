#!/usr/bin/env python3
"""Retire the removed ENG HY1 certificate experiment, never password HY1/SSH."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

UNITS=('frimps-hy1-cert-hop.service','frimps-hy1-cert.service')
TABLE='eng_hy1_cert_hop'
TABLE_MARKER='ENG-HY1-CERT-HOP-v1'

def run(args):return subprocess.run(args,check=True,capture_output=True,text=True).stdout

def table_present():
    if not shutil.which('nft'):return False
    tables=json.loads(run(['nft','-j','list','tables']))['nftables']
    if not any(e.get('table',{}).get('family')=='ip' and e.get('table',{}).get('name')==TABLE for e in tables):return False
    text=run(['nft','list','table','ip',TABLE])
    if not re.search(r'^\s*comment "'+TABLE_MARKER+r'"\s*$',text,re.M):raise ValueError('Refusing to remove an unowned certificate forwarding table')
    return True

def retire(checkout=None,root=Path('/')):
    def system(path):return root/path.lstrip('/')
    paths=[];units=[];state_paths={system('/etc/frimps-hy1-cert')}
    for unit in UNITS:
        path=system('/etc/systemd/system')/unit
        if path.is_symlink():raise ValueError('Refusing an unexpected symlinked certificate unit')
        if not path.exists():continue
        text=path.read_text()
        marker='# ENG-HY1-CERT-HOP\n' if 'hop.' in unit else '# ENG-HY1-CERT\n'
        if marker not in text:raise ValueError('Refusing to stop an unowned unit: '+unit)
        match=re.search(r'^# StateDirectory=(/[A-Za-z0-9_./-]+)$',text,re.M)
        if not match:raise ValueError('Certificate unit has no owned state directory marker')
        state_paths.add(system(match[1]));paths.append(path);units.append(unit)
    metadata=[]
    for state in state_paths:
        if not state.exists():continue
        allowed={'settings.json','accounts.json','server.crt','server.key','client-ca.crt','private','service.json','hopping.json','.accounts.lock'}
        if state.is_symlink() or not state.is_dir() or any(p.name not in allowed or p.is_symlink() for p in state.iterdir()):raise ValueError('Refusing an unexpected certificate state directory')
        data=json.loads((state/'settings.json').read_text())
        if data.get('owner')!='eng-hy1-cert':raise ValueError('Refusing unowned certificate state')
        metadata.append(data);paths.append(state)
    binary=system('/usr/local/libexec/frimps-hy1-cert')
    if binary.exists():
        if binary.is_symlink():raise ValueError('Refusing a symlinked certificate binary')
        digest=hashlib.sha256(binary.read_bytes()).hexdigest()
        if not any(m.get('binarySHA256')==digest for m in metadata):raise ValueError('Certificate binary ownership checksum does not match')
        paths.append(binary)
    helper=system('/usr/local/libexec/frimps-hy1-cert-hop.py')
    if helper.exists():
        if helper.is_symlink() or TABLE_MARKER not in helper.read_text():raise ValueError('Refusing an unowned forwarding helper')
        paths.append(helper)
    runtime=system('/usr/local/lib/frimps-v6')
    directories=[runtime]
    if checkout is not None:directories.append(Path(checkout).resolve())
    markers={'hysteria1-cert.py':"UNIT='frimps-hy1-cert.service'",'hysteria1-cert.sh':'hysteria1-cert.py','hysteria1-cert-build.py':"/'hy1cert'",'HYSTERIA1-CERT.txt':'ENG HYSTERIA 1 CLIENT CERTIFICATES'}
    for directory in set(directories):
        for name,marker in markers.items():
            path=directory/name
            if not path.exists():continue
            if path.is_symlink() or marker not in path.read_text():raise ValueError('Refusing an unowned retired source: '+str(path))
            paths.append(path)
        path=directory/'hy1cert'
        if path.exists():
            if path.is_symlink() or json.loads((path/'contract.json').read_text()).get('type')!='eng-hysteria1-certificate-contract':raise ValueError('Refusing an unowned native source directory')
            paths.append(path)
    table=table_present()
    if (UNITS[0] in units or any('portRange' in m for m in metadata)) and not shutil.which('nft'):raise ValueError('nft is required to retire installed hopping forwarding')
    paths=list(dict.fromkeys(paths))
    if not paths and not table:return None
    backup_root=system('/var/backups/frimps-v6/hy1-certificate-retired')
    backup_root.mkdir(parents=True,exist_ok=True,mode=0o700);os.chmod(backup_root,0o700)
    backup=Path(tempfile.mkdtemp(prefix=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-'),dir=backup_root))
    os.chmod(backup,0o700)
    with tarfile.open(backup/'retired-files.tar.gz','w:gz',dereference=False) as archive:
        for i,path in enumerate(paths):archive.add(path,arcname=f'{i:02d}-{path.name}')
    os.chmod(backup/'retired-files.tar.gz',0o600)
    (backup/'original-paths.json').write_text(json.dumps([str(p) for p in paths],indent=2)+'\n')
    os.chmod(backup/'original-paths.json',0o600)
    if table:
        (backup/'forwarding.nft').write_text(run(['nft','list','table','ip',TABLE]));os.chmod(backup/'forwarding.nft',0o600)
    # Stop aliases first, then terminate authenticated sessions in the removed engine.
    for unit in units:run(['systemctl','disable','--now',unit])
    if table_present():run(['nft','delete','table','ip',TABLE])
    for path in paths:
        if path.is_dir():shutil.rmtree(path)
        else:path.unlink()
    if units:run(['systemctl','daemon-reload'])
    print('Retired ENG HY1 certificate service/aliases. Root-private backup: '+str(backup))
    print('Password/obfs Hysteria 1, SSH certificates and other protocol rules were not changed.')
    return backup

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--checkout',type=Path)
    args=parser.parse_args()
    if os.name!='posix' or os.geteuid()!=0:raise ValueError('Run as root on the Linux VPS')
    os.umask(0o077);retire(args.checkout)

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError,subprocess.CalledProcessError) as error:
        raise SystemExit('HY1 certificate retirement stopped: '+str(error))
