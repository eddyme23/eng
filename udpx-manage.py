#!/usr/bin/env python3
"""Optional ENG UDPx confirmed-v1 transport manager."""
import argparse
import base64
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('eng_fastdns_checks',ROOT/'fastdns-manage.py')
checks=importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
UNIT='frimps-udpx.service'
UNIT_FILE=Path('/etc/systemd/system')/UNIT
BASE=Path('/etc/frimps-v6')
STATE=BASE/'udpx.json'
SCRIPT=Path('/usr/local/libexec/frimps-udpx.py')
KEY=Path('/var/lib/frimps-udpx/server.key')
MARKER='# ENG-UDPX-confirmed-v1\n'


def run(*args,check=True,timeout=30,env=None):
    # Own the subprocess contract: older deployed FastDNS helpers lack env.
    return subprocess.run(list(map(str,args)),capture_output=True,text=True,
                          check=check,timeout=timeout,env=env)


def ownership(data):
    if data.get('owner')!='eng-udpx' or data.get('schema')!=1:
        raise ValueError('Unrecognized UDPx state')
    if not UNIT_FILE.is_file() or UNIT_FILE.is_symlink() or checks.sha(UNIT_FILE)!=data['unitSHA256']:
        raise ValueError('UDPx unit was changed; inspect before continuing')
    if not SCRIPT.is_file() or SCRIPT.is_symlink() or checks.sha(SCRIPT)!=data['scriptSHA256']:
        raise ValueError('UDPx relay integrity check failed')
    return data


def load():
    return ownership(json.loads(STATE.read_text()))


def owns_listener(listen):
    # UDPx1707 is an explicit managed reservation. Do not reuse or relax the
    # FastDNS installer endpoint policy (which intentionally excludes1707).
    host,raw_port=listen.rsplit(':',1)
    address=ipaddress.IPv4Address(host)
    if address.is_unspecified or address.is_multicast or not raw_port.isdecimal():
        raise ValueError('Invalid UDPx listener')
    port=int(raw_port)
    if port!=1707:
        checks.endpoint(listen)
    pid=run('systemctl','show',UNIT,'-p','MainPID','--value').stdout.strip()
    if not pid.isdigit() or int(pid)<=0:return False
    rows=run('ss','-Hlunp','sport = :'+str(port)).stdout.splitlines()
    expected=str(address)+':'+str(port)
    return any(len(row.split())>=4 and row.split()[3]==expected and
               set(re.findall(r'pid=(\d+)',row))=={pid} for row in rows)


def wait_listeners(listeners, timeout=15):
    deadline=time.monotonic()+timeout
    while True:
        if all(owns_listener(listen) for listen in listeners):return
        status=run('systemctl','show',UNIT,'-p','ActiveState','--value').stdout.strip()
        if status=='failed':raise ValueError('UDPx startup failed; inspect its service journal')
        if time.monotonic()>=deadline:raise ValueError('UDPx listener readiness timed out: '+', '.join(listeners))
        time.sleep(.1)


def audit():
    data=load()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    if KEY.is_symlink() or KEY.stat().st_mode & 0o077:
        raise ValueError('UDPx private key permissions are unsafe')
    key=X25519PrivateKey.from_private_bytes(KEY.read_bytes())
    public=base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()
    if public!=data['publicKey']:
        raise ValueError('UDPx server identity differs from installed state')
    checks.backend()
    run('systemctl','is-active','--quiet',UNIT)
    run('systemctl','is-enabled','--quiet',UNIT)
    for listen in data.get('listeners',[data['listen']]):
        if not owns_listener(listen):
            raise ValueError('UDPx does not own its UDP listener')
        checks.network_check(int(listen.rsplit(':',1)[1]))
    print('UDPx '+data['listen']+' ->127.0.0.1:1194/UDP; confirmed-v1; listener/backend verified.')
    print('Actual OpenVPN account login and browsing require app testing.')


def details():
    data=load()
    print(json.dumps({'wire':'eng-udpx-confirmed-v1','OpenVPNMode':7,
        'UdpxPort':data['port'],'UdpxServerPublicKey':data['publicKey'],
        'UdpxMode':'secure','upstream':'127.0.0.1:1194',
        'compatiblePorts':[int(p.rsplit(':',1)[1]) for p in data.get('listeners',[data['listen']])]},indent=2))


def uninstall():
    data=load()
    if data.get('migration1707Backup'):
        raise ValueError('Roll back1707 first: bash ./udpx-1707.sh rollback '+data['migration1707Backup'])
    backup=Path('/var/backups/frimps-v6/udpx')/time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
    backup.mkdir(parents=True,mode=0o700,exist_ok=False)
    for path in (KEY,SCRIPT,UNIT_FILE,STATE):
        if path.is_symlink():
            raise ValueError('Refusing symlink: '+str(path))
        shutil.copyfile(path,backup/path.name)
        (backup/path.name).chmod(0o600)
    run('systemctl','disable','--now',UNIT)
    for path in (SCRIPT,UNIT_FILE,STATE):
        path.unlink()
    # Keep the identity protected on disk so reinstall cannot silently rotate it.
    run('systemctl','daemon-reload')
    print('UDPx removed; identity retained at '+str(KEY)+'; backup '+str(backup))


def install(args):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    if STATE.exists():
        data=load()
        if args.listen:
            requested_host,requested_port=args.listen.rsplit(':',1)
            if requested_host!=data['listen'].rsplit(':',1)[0] or requested_port not in ('1707','5455'):
                raise ValueError('Existing listener differs; refusing replacement')
        audit()
        return
    if UNIT_FILE.exists() or SCRIPT.exists() or KEY.exists():
        raise ValueError('Unmanaged UDPx files exist; inspect before installation')
    # A legacy bootstrap is immediately converted by the public install CLI.
    requested=args.listen or checks.default_listener().rsplit(':',1)[0]+':1707'
    host,requested_port=requested.rsplit(':',1)
    if requested_port not in ('1707','5455'):raise ValueError('UDPx public port is1707; migrate legacy5455 with activate')
    listen=host+':5455'
    host,port=checks.endpoint(listen)
    checks.backend()
    if run('ss','-Hlunp','sport = :'+str(port)).stdout.strip():
        raise ValueError('UDP listener port is occupied')
    checks.network_check(port)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
        probe.bind((host,port))
    key=X25519PrivateKey.generate()
    raw=key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
    pub=base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()
    unit=MARKER+f'''[Unit]
Description=ENG UDPx confirmed-v1 OpenVPN transport
Requires=frimps-openvpn-udp.service
After=network-online.target frimps-openvpn-udp.service frimps-firewall-migration.service frimps-v6-udp-routing.service
[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/bin/python3 {SCRIPT} --listen {host} --port {port} --upstream-port 1194 --key-file {KEY}
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET
LimitNOFILE=2048
MemoryMax=128M
[Install]
WantedBy=multi-user.target
'''
    # DynamicUser receives only a read-only credential, not the root-owned key directory.
    unit=unit.replace(f'--key-file {KEY}', '--key-file ${CREDENTIALS_DIRECTORY}/server.key')
    unit=unit.replace('DynamicUser=yes','DynamicUser=yes\nLoadCredential=server.key:'+str(KEY))
    created=[]
    try:
        KEY.parent.mkdir(parents=True,mode=0o700)
        for path,data,mode in ((KEY,raw,0o600),(SCRIPT,(ROOT/'udpx-relay.py').read_bytes(),0o644),(UNIT_FILE,unit.encode(),0o644)):
            checks.atomic(path,data,mode);created.append(path)
        record={'schema':1,'owner':'eng-udpx','listen':listen,'port':port,'publicKey':pub,
                'scriptSHA256':checks.sha(SCRIPT),'unitSHA256':checks.sha(UNIT_FILE)}
        checks.atomic(STATE,json.dumps(record).encode());created.append(STATE)
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now',UNIT)
        for _ in range(30):
            if checks.owns(UNIT,listen):break
            time.sleep(.1)
        audit()
    except Exception:
        run('systemctl','disable','--now',UNIT,check=False)
        for path in reversed(created):
            path.unlink(missing_ok=True)
        run('systemctl','daemon-reload',check=False)
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('install','audit','details','uninstall'))
    parser.add_argument('--listen')
    args=parser.parse_args()
    if sys.platform!='linux' or os.geteuid()!=0:
        raise ValueError('Run as root on Linux')
    os.umask(0o077)
    import fcntl
    with open('/run/lock/frimps-udpx.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args.action=='install':install(args)
        elif args.action=='audit':audit()
        elif args.action=='uninstall':uninstall()
        else:details()
    if args.action=='install':
        # Release this lock before the transactional migration acquires it.
        result=run('bash',ROOT/'udpx-1707.sh','activate',timeout=180,check=False)
        print(result.stdout,end='')
        if result.returncode:
            raise ValueError('UDPx1707 activation failed; inspect its rollback report: '+result.stderr.strip())
        details()


if __name__=='__main__':
    try:main()
    except ImportError:
        raise SystemExit('UDPx: install Debian python3-cryptography first: apt-get install python3-cryptography')
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        raise SystemExit('UDPx: '+str(error))
