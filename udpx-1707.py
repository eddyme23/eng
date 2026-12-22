#!/usr/bin/env python3
"""Owned migration to UDPx1707 only, retaining the existing relay identity."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('udpx_manager', ROOT/'udpx-manage.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
MARKER = m.BASE/'udpx-1707-reservation.json'
HELPER = Path('/usr/local/libexec/frimps-v6-udp-routing')
ROUTES = m.BASE/'routes.json'
HEALTH = Path('/usr/local/lib/frimps-v6/service-health-v6.sh')
BACKUPS = Path('/var/backups/frimps-v6/udpx-1707')
FILES = (MARKER, HELPER, ROUTES, HEALTH, m.UNIT_FILE, m.SCRIPT, m.STATE)


def expected_rules(interface, reserved=False):
    match=lambda left,right: {'match':dict(op='==',left=left,right=right)}
    iif=match({'meta':{'key':'iifname'}},interface)
    port=lambda value:match({'payload':{'protocol':'udp','field':'dport'}},value)
    direct=[53,443,1194]+([1707] if reserved else [])+[4000]
    socks={'set':[{'range':[1195,1706]},{'range':[1708,3999]}]} if reserved else {'range':[1195,3999]}
    return [[iif,port({'set':direct}),{'accept':None}],
            [iif,port({'range':[6000,19999]}),{'dnat':{'port':5667}}],
            [iif,port({'range':[20000,50000]}),{'dnat':{'port':36712}}],
            [iif,port(socks),{'dnat':{'addr':'169.254.240.2'}}],
            [iif,port({'range':[50001,65535]}),{'dnat':{'port':36717}}],
            [iif,match({'meta':{'key':'l4proto'}},'udp'),{'accept':None}]]


def managed_table(interface, reserved=False):
    data=json.loads(m.run('nft','-j','list','table','ip','frimps_v6_udp').stdout)
    rules=[];chains=[]
    for entry in data['nftables']:
        if 'rule' in entry:rules.append(entry['rule']['expr'])
        elif 'chain' in entry:chains.append(entry['chain'])
        elif not ('metainfo' in entry or 'table' in entry):raise ValueError('Unexpected managed table object')
    if len(chains)!=1 or any(chains[0].get(k)!=v for k,v in dict(name='prerouting',type='nat',hook='prerouting',prio=-100,policy='accept').items()) or rules!=expected_rules(interface,reserved):
        raise ValueError('Managed UDP rules differ from recognized ENG policy; no rules changed')
    return data


def interface():
    text=(m.BASE/'udp-routing.env').read_text()
    found=re.search(r'^interface=([A-Za-z0-9_.:-]+)$',text,re.M)
    if not found:raise ValueError('Managed UDP interface is missing')
    return found[1]


def external_nat_check():
    data=json.loads(m.run('nft','-j','list','ruleset').stdout)
    data['nftables']=[entry for entry in data['nftables'] if not (entry.get('rule',{}).get('family')=='ip' and entry.get('rule',{}).get('table')=='frimps_v6_udp')]
    m.checks.check_nat(data,1707)
    for command in ('iptables-save','iptables-legacy-save'):
        if shutil.which(command):m.checks.check_legacy(m.run(command,'-t','nat').stdout,1707)


def audit():
    data=m.load()
    if data.get('listeners')!=[data['listen']] or data['port']!=1707:
        raise ValueError('UDPx1707-only state is missing; run activate to retire5455')
    reservation=json.loads(MARKER.read_text())
    if reservation.get('owner')!='eng-udpx-1707' or reservation.get('port')!=1707 or reservation.get('phase')!='active':
        raise ValueError('Missing owned reservation')
    managed_table(interface(),True)
    m.audit()
    if m.owns_listener(data['listen'].rsplit(':',1)[0]+':5455'):
        raise ValueError('Legacy5455 is still owned by UDPx')


def rollback(path, internal=False):
    path=Path(path).resolve(strict=True)
    if BACKUPS.resolve() not in path.parents:raise ValueError('Use a managed1707 backup')
    meta=json.loads((path/'transaction.json').read_text())
    if set(meta['files'])!={str(p) for p in FILES}:raise ValueError('Unexpected backup file list')
    for item in meta['files'].values():
        if item and (not re.fullmatch(r'[0-9]+',item['file']) or m.checks.sha(path/item['file'])!=item['sha256']):raise ValueError('Backup checksum failed')
    if m.checks.sha(m.KEY)!=meta['keySHA256']:raise ValueError('Relay identity changed; no rollback attempted')
    if not internal:
        marker=json.loads(MARKER.read_text()) if MARKER.exists() else {}
        preparing=marker.get('phase')=='preparing' and marker.get('owner')=='eng-udpx-1707' and marker.get('backup')==str(path)
        if preparing:
            for name,digest in meta['planned'].items():
                p=Path(name);old=meta['files'][name]
                if not p.is_file() or m.checks.sha(p) not in (digest,old['sha256'] if old else None):raise ValueError('Interrupted migration file changed; inspect before rollback:'+name)
        else:
            data=m.load()
            if data.get('migration1707Backup')!=str(path):
                if all((not Path(name).exists()) if item is None else (Path(name).is_file() and m.checks.sha(Path(name))==item['sha256']) for name,item in meta['files'].items()):
                    managed_table(meta['interface'],meta.get('previousReserved',False));m.audit();print('Migration already rolled back; no service changed.');return
                raise ValueError('Backup does not match current migration')
            managed_table(meta['interface'],True)
            for name,digest in meta.get('installed',{}).items():
                if not Path(name).is_file() or m.checks.sha(Path(name))!=digest:raise ValueError('Managed migration file changed; inspect before rollback:'+name)
    table=(path/'table.nft').read_bytes()
    if m.checks.sha(path/'table.nft')!=meta['tableSHA256']:raise ValueError('Table backup checksum failed')
    m.run('systemctl','stop',m.UNIT)
    for name,item in meta['files'].items():
        p=Path(name)
        if item is None:p.unlink(missing_ok=True)
        else:m.checks.atomic(p,(path/item['file']).read_bytes(),item['mode'])
    with open(path/'restore.nft','wb') as handle:handle.write(b'delete table ip frimps_v6_udp\n'+table)
    m.run('nft','-c','-f',str(path/'restore.nft'))
    m.run('nft','-f',str(path/'restore.nft'))
    m.run('systemctl','daemon-reload')
    m.run('systemctl','start',m.UNIT)
    restored=m.load()
    m.wait_listeners(restored.get('listeners',[restored['listen']]))
    m.audit()
    print('Restored previous UDPx listeners and routing; relay identity retained.')


def activate():
    data=m.load();m.audit()
    host=data['listen'].rsplit(':',1)[0]
    reserved=MARKER.exists()
    iface=interface()
    if reserved:
        reservation=json.loads(MARKER.read_text())
        if reservation.get('owner')!='eng-udpx-1707' or reservation.get('port')!=1707 or reservation.get('phase')!='active':
            raise ValueError('Reservation is not active; inspect or roll back the pending migration')
        managed_table(iface,True)
        if data.get('listeners')==[host+':1707'] and data['port']==1707:
            audit();print('1707-only already configured; no restart.');return
        if data.get('listeners')!=[host+':1707',host+':5455'] or data['port']!=1707:
            raise ValueError('Unrecognized existing UDPx listener state')
    else:
        _,port=m.checks.endpoint(data['listen'])
        if port!=5455:raise ValueError('Expected the managed legacy5455 listener')
        managed_table(iface)
        if m.run('ss','-Hlunp','sport = :1707').stdout.strip():raise ValueError('1707 is already occupied')
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:probe.bind((host,1707))
    external_nat_check()
    if HELPER.is_symlink() or not HELPER.is_file():raise ValueError('Missing owned UDP routing helper')
    unit=m.UNIT_FILE.read_text()
    old_argument='--port 5455 --extra-port 1707' if reserved else '--port 5455'
    if unit.count(old_argument)!=1 or unit.count('--extra-port')!=(1 if reserved else 0):
        raise ValueError('Unrecognized UDPx unit')
    new_unit=unit.replace(old_argument,'--port 1707')
    health_body=None
    if HEALTH.exists():
        health=HEALTH.read_text()
        if 'udpx-1707-reservation.json' not in health:
            if health.count('check() {\n')!=1:raise ValueError('Unrecognized health helper; inspect before migration')
            health=health.replace('check() {\n','check() {\n  if [[ ${1:-} == frimps-udpx.service && -s /etc/frimps-v6/udpx-1707-reservation.json ]] && grep -q \'"phase": "preparing"\' /etc/frimps-v6/udpx-1707-reservation.json; then return 0; fi\n')
        health_body=health.encode()
    BACKUPS.mkdir(parents=True,exist_ok=True,mode=0o700)
    backup=BACKUPS/(time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+uuid.uuid4().hex[:8]);backup.mkdir(mode=0o700)
    meta=dict(interface=iface,previousReserved=reserved,keySHA256=m.checks.sha(m.KEY),files={})
    for i,p in enumerate(FILES):
        if p.is_symlink():raise ValueError('Refusing symlink:'+str(p))
        meta['files'][str(p)]=None
        if p.exists():
            m.checks.atomic(backup/str(i),p.read_bytes(),0o600)
            meta['files'][str(p)]=dict(file=str(i),sha256=m.checks.sha(p),mode=p.stat().st_mode&0o777)
    m.checks.atomic(backup/'table.nft',m.run('nft','list','table','ip','frimps_v6_udp').stdout.encode(),0o600)
    meta['tableSHA256']=m.checks.sha(backup/'table.nft')
    import hashlib
    meta['planned']={str(HELPER):hashlib.sha256((ROOT/'udp-routing.sh').read_bytes()).hexdigest(),str(m.SCRIPT):hashlib.sha256((ROOT/'udpx-relay.py').read_bytes()).hexdigest(),str(m.UNIT_FILE):hashlib.sha256(new_unit.encode()).hexdigest()}
    if health_body is not None:meta['planned'][str(HEALTH)]=hashlib.sha256(health_body).hexdigest()
    m.checks.atomic(backup/'transaction.json',json.dumps(meta).encode(),0o600)
    print('Backup: '+str(backup),flush=True)
    try:
        m.checks.atomic(HELPER,(ROOT/'udp-routing.sh').read_bytes(),0o700)
        marker=dict(schema=1,owner='eng-udpx-1707',port=1707,phase='preparing',backup=str(backup))
        m.checks.atomic(MARKER,json.dumps(marker).encode(),0o600)
        if health_body is not None:m.checks.atomic(HEALTH,health_body,0o755)
        env=dict(os.environ,V6_STATE_DIR=str(m.BASE),V6_PUBLIC_INTERFACE=iface)
        m.run('bash',str(HELPER),'check',env=env)
        m.run('bash',str(HELPER),'apply',env=env)
        m.run('systemctl','stop',m.UNIT)
        m.checks.atomic(m.SCRIPT,(ROOT/'udpx-relay.py').read_bytes(),0o644)
        m.checks.atomic(m.UNIT_FILE,new_unit.encode(),0o644)
        data.update(port=1707,listen=host+':1707',listeners=[host+':1707'],migration1707Backup=str(backup),scriptSHA256=m.checks.sha(m.SCRIPT),unitSHA256=m.checks.sha(m.UNIT_FILE))
        m.checks.atomic(m.STATE,json.dumps(data).encode(),0o600)
        m.run('systemctl','daemon-reload');m.run('systemctl','start',m.UNIT)
        m.wait_listeners(data['listeners'])
        if m.owns_listener(host+':5455'):raise ValueError('Legacy5455 is still owned by UDPx')
        marker['phase']='active'
        m.checks.atomic(MARKER,json.dumps(marker).encode(),0o600)
        audit()
        if m.checks.sha(m.KEY)!=meta['keySHA256']:raise ValueError('Identity unexpectedly changed')
        meta['installed']={str(p):m.checks.sha(p) for p in FILES if p.exists()}
        m.checks.atomic(backup/'transaction.json',json.dumps(meta).encode(),0o600)
    except BaseException as original:
        print('Activation failed: '+str(original),file=sys.stderr)
        try:
            rollback(backup,internal=True)
        except BaseException as recovery:
            raise ValueError('Activation failed: '+str(original)+'; rollback also failed: '+str(recovery)+'; backup retained: '+str(backup)) from original
        raise
    print('Allow UDP1707 in provider/INPUT firewall if necessary. No INPUT rules changed.')
    print('Rollback: bash ./udpx-1707.sh rollback '+str(backup))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    for action in ('activate','audit'):sub.add_parser(action)
    sub.add_parser('rollback').add_argument('backup')
    args=parser.parse_args()
    if sys.platform!='linux' or os.geteuid()!=0:raise ValueError('Run as root on Linux')
    os.umask(0o077)
    import fcntl
    with open('/run/lock/frimps-udpx.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args.action=='activate':activate()
        elif args.action=='audit':audit()
        else:rollback(args.backup)


if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as error:raise SystemExit('UDPx1707: '+str(error))
