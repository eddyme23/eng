#!/usr/bin/env python3
"""ENG-owned FastDNS UDP relay to existing OpenVPN, without PKI/NAT changes."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

UNIT='frimps-fastdns.service'
UNIT_FILE=Path('/etc/systemd/system')/UNIT
BINARY=Path('/usr/local/libexec/frimps-fastdns')
BASE=Path('/etc/frimps-v6')
STATE=BASE/'fastdns.json'
BACKUPS=Path('/var/backups/frimps-v6/fastdns')
ARCH={'x86_64':'amd64','amd64':'amd64','aarch64':'arm64','arm64':'arm64'}.get(platform.machine().lower())
ASSETS={'amd64':'28249654916d89c04b27ceee9e010b922e66d43af55a800915ca1196d91522d4',
        'arm64':'b8f4dd9f2a3d4ad3a894e78e178313d795087c8c1c3ea5a7d846bd3aee5aabd7'}
SHA=ASSETS.get(ARCH)
COMMIT='e58a32d78771e740b5d7b928ffd77425b7df5587'
URL='https://raw.githubusercontent.com/RosarioNetVPN/FastDNS-HexCustom/'+COMMIT+'/fastdns-server-linux-'+str(ARCH)
TEST_UNIT='eng-fastdns-test.service'
TEST_DESCRIPTION='ENG isolated FastDNS test (temporary, no boot persistence)'
MARKER='# ENG-FASTDNS-v1\n'

def run(*args,check=True,timeout=30):
    return subprocess.run(list(map(str,args)),capture_output=True,text=True,check=check,timeout=timeout)

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def atomic(path,data,mode=0o600):
    path=Path(path)
    if path.is_symlink():raise ValueError('Refusing a symlink: '+str(path))
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.fastdns-',dir=path.parent)
    try:
        os.chmod(name,mode)
        with os.fdopen(fd,'wb') as out:out.write(data);out.flush();os.fsync(out.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)

def endpoint(value):
    host,port=value.rsplit(':',1);ip=ipaddress.IPv4Address(host);port=int(port)
    if ip.is_unspecified or ip.is_multicast or not 4001<=port<=5999 or port==5667:
        raise ValueError('Use a specific interface IPv4 and UDP4001..5999 excluding5667; default5454')
    return str(ip),port

def default_listener():
    routes=json.loads(run('ip','-j','-4','route','get','1.1.1.1').stdout)
    if not routes or not routes[0].get('prefsrc'):raise ValueError('Cannot detect interface IPv4; supply --listen IP:5454')
    return str(ipaddress.IPv4Address(routes[0]['prefsrc']))+':5454'

def bounds(value):
    if type(value)==int:return [(value,value)]
    if isinstance(value,dict) and 'range' in value:
        a,b=value['range'];return [(int(a),int(b))]
    if isinstance(value,dict) and 'set' in value:return [p for v in value['set'] for p in bounds(v)]
    raise ValueError('Cannot inspect existing UDP NAT port expression')

def check_nat(data,port):
    for entry in data.get('nftables',[]):
        rule=entry.get('rule',{})
        if rule.get('family') not in ('ip','inet'):continue
        expr=rule.get('expr',[])
        if not any('dnat' in e or 'redirect' in e for e in expr):continue
        ranges=[];tcp=False
        for e in expr:
            match=e.get('match',{});left=match.get('left',{})
            if not isinstance(left,dict):continue
            payload=left.get('payload',{})
            if payload.get('protocol')=='tcp' or (left.get('meta',{}).get('key')=='l4proto' and match.get('right')=='tcp'):tcp=True
            if payload.get('protocol')=='udp' and payload.get('field')=='dport':
                if match.get('op','==') not in ('==','in'):raise ValueError('Noninclusive UDP NAT match requires review')
                ranges+=bounds(match.get('right'))
        if tcp:continue
        if not ranges:raise ValueError('Unbounded/ambiguous foreign NAT requires review; no rules changed')
        if any(a<=port<=b for a,b in ranges):raise ValueError('UDP port is redirected by existing NAT; no rules changed')

def check_legacy(text,port):
    for line in text.splitlines():
        if not line.startswith('-A '):continue
        args=shlex.split(line)
        if not any(v in args for v in ('DNAT','REDIRECT')):continue
        if '-p' in args:
            proto=args[args.index('-p')+1]
            if proto=='tcp':continue
            if proto not in ('udp','17','all'):raise ValueError('Ambiguous legacy NAT protocol requires review first')
        flag=next((f for f in ('--dport','--dports') if f in args),None)
        if not flag or '!' in args:raise ValueError('Catch-all or inverted legacy NAT requires review first')
        for text in args[args.index(flag)+1].split(','):
            pair=text.split(':');a=int(pair[0]);b=int(pair[-1])
            if a<=port<=b:raise ValueError('Legacy UDP redirect overlaps FastDNS port')

def network_check(port):
    check_nat(json.loads(run('nft','-j','list','ruleset').stdout),port)
    for command in ('iptables-save','iptables-legacy-save'):
        if shutil.which(command):check_legacy(run(command,'-t','nat').stdout,port)

def owns(unit,listen):
    pid=run('systemctl','show',unit,'-p','MainPID','--value').stdout.strip()
    rows=run('ss','-Hlunp','sport = :'+str(endpoint(listen)[1])).stdout.splitlines()
    return pid.isdigit() and int(pid)>0 and any(len(row.split())>=4 and row.split()[3]==listen and set(re.findall(r'pid=(\d+)',row))=={pid} for row in rows)

def backend():
    run('systemctl','is-active','--quiet','frimps-openvpn-udp.service')
    pid=run('systemctl','show','frimps-openvpn-udp.service','-p','MainPID','--value').stdout.strip()
    rows=run('ss','-Hlunp','sport = :1194').stdout
    if not pid.isdigit() or int(pid)==0 or not re.search(r'pid='+pid+r'[,)]',rows):raise ValueError('Managed OpenVPN UDP1194 listener is unavailable')

def unit_text(listen):
    endpoint(listen)
    return MARKER+f'''[Unit]
Description=ENG FAST DNS relay to existing OpenVPN UDP
Requires=frimps-openvpn-udp.service
After=network-online.target frimps-openvpn-udp.service frimps-firewall-migration.service frimps-v6-udp-routing.service
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
ExecStart={BINARY} -listen {listen} -upstream 127.0.0.1:1194
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6
MemoryMax=192M
Environment=GOMEMLIMIT=128MiB
TasksMax=128
LimitNOFILE=4096
[Install]
WantedBy=multi-user.target
'''

def load():
    data=json.loads(STATE.read_text())
    if data.get('schema')!=1 or data.get('owner')!='eng-fastdns' or data.get('binarySHA256')!=SHA:raise ValueError('Unrecognized FastDNS state')
    endpoint(data['listen'])
    if not UNIT_FILE.exists() or not UNIT_FILE.read_text().startswith(MARKER) or sha(UNIT_FILE)!=data.get('unitSHA256'):raise ValueError('Managed FastDNS unit changed; inspect before continuing')
    if not BINARY.is_file() or BINARY.is_symlink() or sha(BINARY)!=SHA:raise ValueError('Managed FastDNS binary integrity failed')
    return data

def audit():
    data=load();backend();network_check(endpoint(data['listen'])[1])
    run('systemctl','is-active','--quiet',UNIT);run('systemctl','is-enabled','--quiet',UNIT)
    if not owns(UNIT,data['listen']):raise ValueError('FastDNS service does not own its UDP listener')
    print('FAST DNS '+data['listen']+' ->127.0.0.1:1194/UDP; active/enabled; pin/listener checked.')
    print('Local checks do not prove provider firewall, OpenVPN login or client browsing.')
    return data

def test_command(listen):
    if run('systemctl','is-active','--quiet',TEST_UNIT,check=False).returncode!=0:return None
    if run('systemctl','show',TEST_UNIT,'-p','Description','--value').stdout.strip()!=TEST_DESCRIPTION:raise ValueError('Unowned temporary FastDNS unit')
    pid=run('systemctl','show',TEST_UNIT,'-p','MainPID','--value').stdout.strip()
    if not pid.isdigit():raise ValueError('Invalid temporary FastDNS PID')
    command=(Path('/proc')/pid/'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
    if command[1:]!=['-listen',listen,'-upstream','127.0.0.1:1194'] or sha(Path(command[0]))!=SHA or not owns(TEST_UNIT,listen):
        raise ValueError('Temporary FastDNS instance differs from the reviewed test')
    return command

def install(args):
    if STATE.exists():
        data=load()
        if args.listen and args.listen!=data['listen']:raise ValueError('Preserving existing listener; uninstall explicitly before changing its port')
        audit();return
    for path in (UNIT_FILE,BINARY):
        if path.exists() or path.is_symlink():raise ValueError('Refusing to overwrite unmanaged path: '+str(path))
    if run('systemctl','cat',UNIT,check=False).returncode==0:raise ValueError('Unmanaged FastDNS unit is already installed')
    listen=args.listen or default_listener();host,port=endpoint(listen)
    backend();network_check(port)
    test=test_command(listen) if args.adopt_test else None
    if not test:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:sock.bind((host,port))
    # Validate download before switching any running listener. Download only the
    # pinned standalone binary, never the reference all-in-one installer.
    with tempfile.TemporaryDirectory(prefix='eng-fastdns-') as temp:
        downloaded=Path(temp)/'fastdns-server'
        if args.binary:shutil.copyfile(args.binary,downloaded)
        else:run('curl','--fail','--location','--proto','=https','--tlsv1.2','--max-time','120','--output',downloaded,URL,timeout=130)
        if sha(downloaded)!=SHA:raise ValueError('FastDNS binary checksum mismatch; nothing activated')
        payload=downloaded.read_bytes()
    BACKUPS.mkdir(parents=True,exist_ok=True,mode=0o700)
    backup=Path(tempfile.mkdtemp(prefix='install-',dir=BACKUPS));backup.chmod(0o700)
    manifest={'action':'install','listen':listen,'temporaryCommand':test,'created':[str(UNIT_FILE),str(BINARY),str(STATE)]}
    atomic(backup/'operation.json',(json.dumps(manifest,indent=2)+'\n').encode())
    stopped=False;activated=False
    try:
        if not BINARY.parent.exists():BINARY.parent.mkdir(parents=True);BINARY.parent.chmod(0o755)
        atomic(BINARY,payload,0o755)
        text=unit_text(listen);atomic(UNIT_FILE,text.encode(),0o644)
        record={'schema':1,'owner':'eng-fastdns','listen':listen,'port':port,'upstream':'127.0.0.1:1194',
                'binarySHA256':SHA,'unitSHA256':sha(UNIT_FILE),'sourceCommit':COMMIT,'backup':str(backup)}
        atomic(STATE,(json.dumps(record,indent=2)+'\n').encode())
        if test:run('systemctl','stop',TEST_UNIT);stopped=True
        run('systemctl','daemon-reload');activated=True
        run('systemctl','enable','--now',UNIT)
        for _ in range(40):
            if owns(UNIT,listen):break
            time.sleep(.1)
        else:raise ValueError('FastDNS failed to acquire its listener')
        audit()
    except Exception:
        if activated:run('systemctl','disable','--now',UNIT,check=False)
        for path in (UNIT_FILE,BINARY,STATE):
            if path.exists():path.unlink()
        run('systemctl','daemon-reload',check=False)
        if stopped:run('systemd-run','--unit='+TEST_UNIT,'--description='+TEST_DESCRIPTION,'--collect','--property=RuntimeMaxSec=2h',*test)
        raise
    print('Installed FAST DNS. Allow inbound UDP'+str(port)+' in provider/host INPUT firewalls; no NAT/firewall rules changed.')
    print('Existing OpenVPN accounts, PKI, DNSTT and Slipstream preserved. Backup: '+str(backup))

def uninstall():
    data=load()
    BACKUPS.mkdir(parents=True,exist_ok=True,mode=0o700)
    backup=Path(tempfile.mkdtemp(prefix='uninstall-',dir=BACKUPS));backup.chmod(0o700)
    for path in (UNIT_FILE,BINARY,STATE):shutil.copyfile(path,backup/path.name);(backup/path.name).chmod(0o600)
    run('systemctl','disable','--now',UNIT)
    for path in (UNIT_FILE,BINARY,STATE):path.unlink()
    marker=BASE/'stopped-services'/UNIT;dropin=UNIT_FILE.parent/(UNIT+'.d')/'95-eng-operator-stop.conf'
    expected='# ENG-OPERATOR-STOP\n[Unit]\nConditionPathExists=!'+marker.as_posix()+'\n'
    if dropin.is_file() and dropin.read_text()==expected:
        dropin.unlink()
        if marker.exists():marker.unlink()
    run('systemctl','daemon-reload')
    print('FAST DNS removed; existing OpenVPN/DNS accounts and services retained. Backup: '+str(backup))

def details():
    if not STATE.exists():print('  FAST DNS   : Not installed');return
    data=load()
    active=run('systemctl','is-active',UNIT,check=False).stdout.strip()
    print('  FAST DNS   : '+data['listen']+' UDP ['+active+']')
    print('  Gen        : OpenVPN method FAST DNS; dedicated FastDNSPort='+str(data['port']))
    print('  Auth       : Existing OpenVPN account/profile; normal UDP1194 remains separate')

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    i=sub.add_parser('install');i.add_argument('--listen');i.add_argument('--binary');i.add_argument('--adopt-test',action='store_true')
    for name in ('audit','uninstall','details'):sub.add_parser(name)
    args=p.parse_args()
    if sys.platform!='linux' or os.geteuid()!=0 or ARCH not in ASSETS:raise ValueError('Requires root on Linux amd64 or arm64')
    os.umask(0o077)
    import fcntl
    with open('/run/lock/frimps-fastdns.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args.action=='install':install(args)
        elif args.action=='audit':audit()
        elif args.action=='uninstall':uninstall()
        else:details()

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as error:raise SystemExit('FAST DNS: '+str(error))
