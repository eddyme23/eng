#!/usr/bin/env python3
"""Opt-in transactional BHTTP v1/v2 frontend on existing public ports."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT=Path(__file__).resolve().parent
BASE=Path('/etc/frimps-v6')
V1UNIT=Path('/etc/systemd/system/frimps-bhttp.service')
STATE=BASE/'bhttp2-state.json'
CONFIG=BASE/'bhttp-mux.json'
DROPIN=Path('/etc/systemd/system/frimps-bhttp.service.d/50-bhp2-mux.conf')
V2UNIT=Path('/etc/systemd/system/frimps-bhttp2.service')
MUXUNIT=Path('/etc/systemd/system/frimps-bhttp-mux.service')
BINARY=Path('/usr/local/libexec/frimps-bhttp-mux')
BACKEND=Path('/opt/frimps-bhttp2/server.py')
BACKUPS=Path('/var/backups/frimps-v6/bhttp2')
V1='127.0.0.1:19091'
V2='127.0.0.1:19092'

def run(*args,check=True,timeout=40):
    return subprocess.run(list(map(str,args)),text=True,capture_output=True,check=check,timeout=timeout)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def module(path):
    spec=importlib.util.spec_from_file_location('eng_bhp2_probe',path)
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj);return obj
def atomic(path,data,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.is_symlink():raise ValueError('Refusing symlink: '+str(path))
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as handle:
        tmp=Path(handle.name);handle.write(data)
    tmp.chmod(mode);tmp.replace(path)
def owned(unit,endpoint):
    pid=run('systemctl','show',unit,'-p','MainPID','--value').stdout.strip()
    rows=run('ss','-H','-ltnp','sport = :'+endpoint.rsplit(':',1)[1]).stdout.splitlines()
    addresses={endpoint}
    if endpoint.startswith('0.0.0.0:'):addresses.add('*:'+endpoint.rsplit(':',1)[1])
    return pid.isdigit() and int(pid)>0 and any(len(r.split())>=4 and r.split()[3] in addresses and set(re.findall(r'pid=(\d+)',r))=={pid} for r in rows)
def wait(unit,endpoint):
    for _ in range(30):
        if owned(unit,endpoint):return
        time.sleep(.1)
    raise ValueError(unit+' does not own '+endpoint)
def free(endpoint):
    host,port=endpoint.rsplit(':',1)
    with socket.socket() as s:s.bind((host,int(port)))
def original():
    env=BASE/'bhttp.env';unit=V1UNIT
    text=env.read_text()
    if not re.search(r'^BHTTP_ENGINE=crisdev$',text,re.M):raise ValueError('Install the existing CRISDEV BHTTP v1 engine first.')
    found=re.search(r'^BHTTP_PORTS="([0-9 ]+)"$',text,re.M)
    if not found:raise ValueError('Unrecognized managed BHTTP ports.')
    ports=[int(p) for p in found[1].split()]
    if not ports or len(set(ports))!=len(ports) or any(p not in (90,8180,8081) for p in ports):raise ValueError('Unexpected BHTTP public ports.')
    starts=re.findall(r'^ExecStart=(.+)$',run('systemctl','cat','frimps-bhttp.service').stdout,re.M)
    if len(starts)!=1 or not starts[0].startswith('/opt/frimps-bhttp/bhttp-server ') or not re.search(r'--target\s+127\.0\.0\.1:22(?:\s|$)',starts[0]):raise ValueError('Unrecognized v1 unit or SSH backend; no change made.')
    match=re.search(r'--listen\s+(\S+)',starts[0])
    if not match or set(match[1].split(','))!={'0.0.0.0:'+str(p) for p in ports}:raise ValueError('v1 listener and port metadata differ.')
    private=starts[0][:match.start(1)]+V1+starts[0][match.end(1):]
    return ports,private,{str(p):sha(p) for p in (env,unit)}
def unchanged(record):
    for p,h in record['protected'].items():
        if sha(Path(p))!=h:raise ValueError('Original BHTTP v1 unit/metadata changed; review before continuing.')
def units():
    v2=f'''[Unit]
Description=ENG BHTTP v2 private SSH transport
Wants=network-online.target
After=network-online.target ssh.service
[Service]
ExecStart=/usr/bin/python3 {BACKEND} --listen {V2} --ssh-target 127.0.0.1:22
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET
TasksMax=160
MemoryMax=192M
LimitNOFILE=512
LimitCORE=0
[Install]
WantedBy=multi-user.target
'''
    mux=f'''[Unit]
Description=ENG shared BHTTP v1/v2 frontend
Wants=network-online.target frimps-bhttp.service frimps-bhttp2.service
After=network-online.target frimps-bhttp.service frimps-bhttp2.service
[Service]
ExecStart={BINARY} --config {CONFIG}
Restart=on-failure
RestartSec=2
Environment=GOMEMLIMIT=48MiB
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET
TasksMax=96
MemoryMax=64M
LimitNOFILE=2048
LimitCORE=0
[Install]
WantedBy=multi-user.target
'''
    return v2,mux
def health(record,streams=True):
    unchanged(record)
    for path,h in record['installed'].items():
        if not Path(path).is_file() or sha(Path(path))!=h:raise ValueError('Managed BHTTP v2 file changed: '+path)
    for unit,endpoint in [('frimps-bhttp.service',V1),('frimps-bhttp2.service',V2)]+[('frimps-bhttp-mux.service','0.0.0.0:'+str(p)) for p in record['ports']]:
        run('systemctl','is-active','--quiet',unit);run('systemctl','is-enabled','--quiet',unit);wait(unit,endpoint)
    if streams:
        run(sys.executable,ROOT/'bhttp-probe.py','--ports',*map(str,record['ports']),timeout=60)
        probe=module(ROOT/'bhttp2/probe.py')
        for port in record['ports']:
            probe.check_capability(('127.0.0.1',port));probe.check_persistence(('127.0.0.1',port))
    print('Shared BHTTP v1/v2 listeners verified; actual account login/mobile browsing are separate checks.')
def rollback(directory,internal=False):
    directory=Path(directory).resolve(strict=True)
    if BACKUPS.resolve() not in directory.parents:raise ValueError('Use a managed BHTTP v2 backup.')
    old=json.loads((directory/'transaction.json').read_text())
    paths=(DROPIN,V2UNIT,MUXUNIT,BINARY,BACKEND,CONFIG,STATE)
    if set(old['files'])!={str(p) for p in paths}:raise ValueError('Unexpected backup file list.')
    if not internal:
        if not STATE.exists():
            if not any(p.exists() for p in paths):
                for port in old['ports']:wait('frimps-bhttp.service','0.0.0.0:'+str(port))
                print('BHTTP v2 is already rolled back.');return
            raise ValueError('Partial setup without state requires review.')
        record=json.loads(STATE.read_text())
        if Path(record['backup'])!=directory:raise ValueError('Backup does not match active setup.')
        unchanged(record)
        for p,h in record['installed'].items():
            if not Path(p).exists() and record['phase']=='preparing':continue
            if not Path(p).is_file() or sha(Path(p))!=h:raise ValueError('Managed file changed; rollback stopped.')
    for u in ('frimps-bhttp-mux.service','frimps-bhttp2.service'):run('systemctl','disable','--now',u,check=False)
    for p in paths:
        # Preflight requires all these paths absent; only this setup's files removed.
        if p.exists():p.unlink()
    run('systemctl','daemon-reload')
    if not all(owned('frimps-bhttp.service','0.0.0.0:'+str(port)) for port in old['ports']):
        run('systemctl','restart','frimps-bhttp.service')
    for port in old['ports']:wait('frimps-bhttp.service','0.0.0.0:'+str(port))
    run(sys.executable,ROOT/'bhttp-probe.py','--ports',*map(str,old['ports']),timeout=60)
    print('Original CRISDEV BHTTP v1 public listeners restored.')
def install():
    if STATE.exists():
        record=json.loads(STATE.read_text())
        if record['phase']!='active':raise ValueError('Interrupted setup; rollback '+record['backup'])
        health(record);return
    for p in (DROPIN,V2UNIT,MUXUNIT,BINARY,BACKEND,CONFIG):
        if p.exists() or p.is_symlink():raise ValueError('Existing unmanaged v2 path: '+str(p))
    for u in ('frimps-bhttp2.service','frimps-bhttp-mux.service'):
        if run('systemctl','cat',u,check=False).returncode==0:raise ValueError('Existing unmanaged unit: '+u)
    helper=Path('/usr/local/lib/frimps-v6/service-health-v6.sh')
    if helper.exists() and sha(helper)!=sha(ROOT/'service-health-v6.sh'):raise ValueError('Refresh helpers first: bash ./refresh-menu-v6.sh')
    for u in ('frimps-bhttp.service',):run('systemctl','is-active','--quiet',u);run('systemctl','is-enabled','--quiet',u)
    ports,private,protected=original()
    for p in ports:wait('frimps-bhttp.service','0.0.0.0:'+str(p))
    free(V1);free(V2)
    module(ROOT/'slipstream-install.py').memory_preflight()
    pin=json.loads((ROOT/'bhttp2/pin.json').read_text());binary=ROOT/'bhttp2/bhttp-mux-linux-amd64'
    if pin.get('target')!='linux-amd64' or sha(binary)!=pin['sha256'] or binary.read_bytes()[:4]!=b'\x7fELF':raise ValueError('Frontend binary integrity failed.')
    run(sys.executable,ROOT/'bhttp-probe.py','--ports',*map(str,ports),timeout=60)
    config={'listen':['0.0.0.0:'+str(p) for p in ports],'v1':V1,'v2':V2}
    with tempfile.NamedTemporaryFile(mode='w',delete=False) as handle:json.dump(config,handle);tmp=Path(handle.name)
    try:run(binary,'--config',tmp,'--check')
    finally:tmp.unlink()
    BACKUPS.mkdir(parents=True,mode=0o700,exist_ok=True)
    backup=BACKUPS/(time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+uuid.uuid4().hex[:8]);backup.mkdir(mode=0o700)
    v2,mux=units()
    content={DROPIN:(('[Service]\nExecStart=\nExecStart='+private+'\n').encode(),0o644),
      V2UNIT:(v2.encode(),0o644),MUXUNIT:(mux.encode(),0o644),BINARY:(binary.read_bytes(),0o755),
      BACKEND:((ROOT/'bhttp2/server.py').read_bytes(),0o644),CONFIG:((json.dumps(config,indent=2)+'\n').encode(),0o600)}
    old={'ports':ports,'files':[str(p) for p in (*content,STATE)]}
    (backup/'transaction.json').write_text(json.dumps(old))
    record={'phase':'preparing','ports':ports,'protected':protected,'backup':str(backup),
      'installed':{str(p):hashlib.sha256(data).hexdigest() for p,(data,mode) in content.items()}}
    atomic(STATE,(json.dumps(record,indent=2)+'\n').encode(),0o600)
    print('BHTTP v2 backup: '+str(backup),flush=True)
    try:
        for p in (V2UNIT,MUXUNIT,BINARY,BACKEND,CONFIG):atomic(p,*content[p])
        run('systemctl','daemon-reload');run('systemctl','enable','--now','frimps-bhttp2.service');wait('frimps-bhttp2.service',V2)
        probe=module(ROOT/'bhttp2/probe.py');probe.check_capability(('127.0.0.1',19092));probe.check_persistence(('127.0.0.1',19092))
        run('systemctl','enable','frimps-bhttp-mux.service')
        atomic(DROPIN,*content[DROPIN]);run('systemctl','daemon-reload')
        print('Switching shared BHTTP ports; existing BHTTP sessions disconnect.',flush=True)
        run('systemctl','restart','frimps-bhttp.service');wait('frimps-bhttp.service',V1)
        run('systemctl','start','frimps-bhttp-mux.service');health(record)
        record['phase']='active';atomic(STATE,(json.dumps(record,indent=2)+'\n').encode(),0o600)
    except BaseException:
        print('BHTTP v2 setup failed; restoring v1 public listeners.',file=sys.stderr);rollback(backup,True);raise
    print('BHTTP v1 and v2 share TCP '+', '.join(map(str,ports)))
    print('Rollback: bash ./bhttp2-manage.sh rollback '+str(backup))
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('install');sub.add_parser('audit');r=sub.add_parser('rollback');r.add_argument('backup')
    args=p.parse_args()
    if sys.platform!='linux' or platform.machine() not in ('x86_64','amd64') or os.geteuid()!=0:p.error('Run as root on Linux amd64.')
    if os.environ.get('V6_STATE_DIR','/etc/frimps-v6')!='/etc/frimps-v6':p.error('This shared-listener integration currently requires /etc/frimps-v6; no custom state was changed.')
    import fcntl
    with open('/run/lock/frimps-bhttp2.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        try:
            if args.action=='install':install()
            elif args.action=='audit':health(json.loads(STATE.read_text()))
            else:rollback(args.backup)
            return 0
        except (ValueError,OSError,subprocess.SubprocessError) as e:print('BHTTP v2: '+str(e),file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
