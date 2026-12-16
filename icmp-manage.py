#!/usr/bin/env python3
"""Explicit experimental EIC1 service setup; no firewall, routing or DNS edits."""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent
STATE = Path('/etc/frimps-v6/icmp.json')
UNIT = Path('/etc/systemd/system/frimps-icmp.service')
BINARY = Path('/usr/local/libexec/frimps-icmp')
BACKUPS = Path('/var/backups/frimps-v6/icmp')


def atomic(path, body, mode):
    if path.is_symlink():
        raise ValueError('Refusing symlink: ' + str(path))
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(body)
        temporary = Path(handle.name)
    temporary.chmod(mode)
    temporary.replace(path)


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=15)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_pin():
    spec = importlib.util.spec_from_file_location('masterdns_pin', ROOT / 'masterdns-manage.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.host_pin()


def unit_text(address):
    return f'''# ENG-EIC1-v1
[Unit]
Description=ENG experimental EIC1 carrier to existing SSH22
After=network-online.target ssh.service
[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 {BINARY} --listen {address}
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_UNIX
Restart=on-failure
RestartSec=2
MemoryMax=192M
LimitNOFILE=128
TasksMax=8
[Install]
WantedBy=multi-user.target
'''


def load():
    data = json.loads(STATE.read_text())
    if data.get('owner') != 'eng-eic1' or data.get('schema') != 1:
        raise ValueError('Unrecognized ICMP state')
    for name, digest in data['installed'].items():
        path = Path(name)
        if path.is_symlink() or not path.is_file() or sha(path) != digest:
            raise ValueError('Managed ICMP file changed: ' + name)
    return data


def install(address):
    address = ipaddress.IPv4Address(address)
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise ValueError('Use the local public IPv4 assigned to this VPS')
    if STATE.exists():
        if load()['listen'] != str(address):
            raise ValueError('Installed address differs; remove explicitly first')
        audit()
        return
    for path in (UNIT, BINARY, STATE):
        if path.is_symlink() or path.exists():
            raise ValueError('Unmanaged path: ' + str(path))
    # Test exact raw socket bind and SSH22 before publishing anything.
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as probe:
        probe.bind((str(address), 0))
    with socket.create_connection(('127.0.0.1', 22), timeout=3) as probe:
        if not probe.recv(255).startswith(b'SSH-2.0-'):
            raise ValueError('SSH22 banner missing')
    body = (ROOT / 'icmp-stream.py').read_bytes()
    pin = host_pin()
    if b'EIC1' not in body:
        raise ValueError('Missing server source')
    for path in (STATE, UNIT, BINARY):
        path.parent.mkdir(parents=True, exist_ok=True)
    try:
        BINARY.write_bytes(body)
        BINARY.chmod(0o755)
        UNIT.write_text(unit_text(address))
        UNIT.chmod(0o644)
        data = dict(schema=1, owner='eng-eic1', listen=str(address), experimental=True,
                    sshHostKeyPin=pin,
                    installed={str(p): sha(p) for p in (BINARY, UNIT)})
        STATE.write_text(json.dumps(data, indent=2) + '\n')
        STATE.chmod(0o600)
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', '--now', 'frimps-icmp.service')
        audit()
    except BaseException:
        subprocess.run(['systemctl', 'disable', '--now', 'frimps-icmp.service'], capture_output=True)
        for path in (STATE, UNIT, BINARY):
            if path.exists():
                path.unlink()
        subprocess.run(['systemctl', 'daemon-reload'], capture_output=True)
        raise
    print('Installed experimental EIC1. No DNS/NAT/sysctl/firewall/account changes. Actual client login/browsing not tested.')


def audit():
    load()
    run('systemctl', 'is-enabled', '--quiet', 'frimps-icmp.service')
    run('systemctl', 'is-active', '--quiet', 'frimps-icmp.service')
    print('EIC1 service active and managed files verified; this does not prove ICMP reachability or SSH account login.')


def export():
    data = load()
    pin = host_pin()
    if pin != data['sshHostKeyPin']:
        raise ValueError('SSH22 host key changed; review before exporting a new pin')
    profile = dict(server=data['listen'], sshHostKeyPin=pin, user='', password='')
    print(json.dumps(dict(schema=1, type='eng-icmp-server', family='icmp', appMode=18,
        runtimeMode=95, genServerTemplate={'IcmpProfile': json.dumps(profile)},
        templateOnly=True, sshAuthentication='Existing SSH password or root SSHAccountBundle certificate policy; no password fallback'), indent=2))


def remove():
    load()  # Refuse deleting unowned/modified files.
    run('systemctl', 'disable', '--now', 'frimps-icmp.service')
    for path in (STATE, UNIT, BINARY):
        path.unlink()
    run('systemctl', 'daemon-reload')
    print('Owned EIC1 service removed; accounts and other protocols retained.')


def restore_update(backup, internal=False):
    backup = Path(backup).resolve(strict=True)
    if BACKUPS.resolve() not in backup.parents:
        raise ValueError('Use a managed ICMP update backup')
    meta = json.loads((backup / 'transaction.json').read_text())
    if set(meta) != {'serverSHA256', 'stateSHA256', 'unitSHA256'}:
        raise ValueError('Invalid update backup metadata')
    if sha(backup / 'server') != meta['serverSHA256'] or sha(backup / 'state') != meta['stateSHA256']:
        raise ValueError('Backup checksum failed; no service stopped')
    if sha(UNIT) != meta['unitSHA256']:
        raise ValueError('ICMP unit changed; inspect before rollback')
    if not internal:
        current = load()
        if current.get('updateBackup') != str(backup):
            if sha(BINARY) == meta['serverSHA256'] and sha(STATE) == meta['stateSHA256']:
                print('ICMP update already rolled back; no service changed.')
                return
            raise ValueError('Backup does not match current update')
    run('systemctl', 'stop', 'frimps-icmp.service')
    atomic(BINARY, (backup / 'server').read_bytes(), 0o755)
    atomic(STATE, (backup / 'state').read_bytes(), 0o600)
    run('systemctl', 'start', 'frimps-icmp.service')
    audit()
    print('Previous owned ICMP server restored; other protocols and accounts unchanged.')


def update():
    data = load()
    audit()  # Only update an already active, owned installation.
    body = (ROOT / 'icmp-stream.py').read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    if digest == sha(BINARY):
        print('ICMP source already installed; no restart.')
        return
    if host_pin() != data['sshHostKeyPin']:
        raise ValueError('SSH22 host pin changed; inspect before update')
    BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = BACKUPS / (time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:8])
    backup.mkdir(mode=0o700)
    atomic(backup / 'server', BINARY.read_bytes(), 0o600)
    atomic(backup / 'state', STATE.read_bytes(), 0o600)
    meta = dict(serverSHA256=sha(BINARY), stateSHA256=sha(STATE), unitSHA256=sha(UNIT))
    atomic(backup / 'transaction.json', json.dumps(meta).encode(), 0o600)
    print('ICMP update backup: ' + str(backup), flush=True)
    print('Updating disconnects the current ICMP session only.', flush=True)
    try:
        run('systemctl', 'stop', 'frimps-icmp.service')
        atomic(BINARY, body, 0o755)
        data['installed'][str(BINARY)] = digest
        data['updateBackup'] = str(backup)
        atomic(STATE, (json.dumps(data, indent=2) + '\n').encode(), 0o600)
        run('systemctl', 'start', 'frimps-icmp.service')
        audit()
    except BaseException:
        restore_update(backup, internal=True)
        raise
    print('Rollback: bash ./icmp-manage.sh rollback ' + str(backup))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='action', required=True)
    sub.add_parser('install').add_argument('--listen', required=True)
    for action in ('audit', 'remove', 'export', 'update'):
        sub.add_parser(action)
    sub.add_parser('rollback').add_argument('backup')
    args = p.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise ValueError('Run as root on Linux')
    os.umask(0o077)
    import fcntl
    with open('/run/lock/frimps-icmp.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == 'install':
            install(args.listen)
        elif args.action == 'audit':
            audit()
        elif args.action == 'export':
            export()
        elif args.action == 'update':
            update()
        elif args.action == 'rollback':
            restore_update(args.backup)
        else:
            remove()


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit('EIC1: ' + str(error))
