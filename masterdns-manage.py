#!/usr/bin/env python3
"""Transactional MasterDNS route to existing SSH22; preserves DNSTT and Slipstream."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('dispatch', ROOT / 'dns-dispatch.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
COMMIT = '7198b45b86c7def2e226e41bcca3eca8ca2ea502'
STATE = Path('/etc/frimps-v6/masterdns.json')
UNIT = Path('/etc/systemd/system/frimps-masterdns.service')
BINARY = Path('/usr/local/libexec/frimps-masterdns')
CLIENT = Path('/usr/local/libexec/frimps-masterdns-client')
KEY = Path('/etc/frimps-v6/masterdns.key')
CONFIG = Path('/etc/frimps-v6/masterdns.toml')
BACKUPS = Path('/var/backups/frimps-v6/masterdns')
PRIVATE = '127.0.0.1:15354'
FILES = (STATE, UNIT, BINARY, CLIENT, KEY, CONFIG, d.CONFIG, d.BINARY, d.STATE)


def domain(value):
    value = value.lower().rstrip('.')
    if len(value) > 100 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value):
        raise ValueError('Use a separate DNS domain of at most 100 characters')
    return value


def transport_key(value):
    if not re.fullmatch(r'[0-9a-fA-F]{32}', value):
        raise ValueError('Transport key must contain exactly 32 ASCII hexadecimal characters')
    return value


def host_pin():
    # Query the SSH22 listener: a stale host public-key file need not match its config.
    # Fresh-install stream checks can briefly exhaust OpenSSH MaxStartups.
    for attempt in range(3):
        try:
            result = d.run('ssh-keyscan', '-T', '5', '-p', '22', '-t', 'ed25519', '127.0.0.1', timeout=8)
            break
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt == 2:
                raise
            time.sleep(attempt + 1)
    rows = [r.split() for r in result.stdout.splitlines() if r and not r.startswith('#')]
    if len(rows) != 1 or len(rows[0]) != 3 or rows[0][1] != 'ssh-ed25519':
        raise ValueError('SSH22 must provide one Ed25519 host key for the app pin')
    import base64
    raw = base64.b64decode(rows[0][2], validate=True)
    return 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')


def server_config(zone, key_path):
    return '\n'.join([
        'DOMAIN = [' + json.dumps(zone) + ']', 'PROTOCOL_TYPE = "TCP"',
        'FORWARD_IP = "127.0.0.1"', 'FORWARD_PORT = 22',
        'UDP_HOST = "127.0.0.1"', 'UDP_PORT = 15354', 'FALLBACK = ""',
        'DATA_ENCRYPTION_METHOD = 5', 'ENCRYPTION_KEY_FILE = ' + json.dumps(str(key_path)),
        'SUPPORTED_UPLOAD_COMPRESSION_TYPES = [0]', 'SUPPORTED_DOWNLOAD_COMPRESSION_TYPES = [0]',
        'MAX_ALLOWED_CLIENT_ACTIVE_SESSION = 16', 'MAX_ALLOWED_CLIENT_ACTIVE_STREAMS_PER_SESSION = 64',
        'LOG_LEVEL = "ERROR"', ''])


def client_config(zone, key, port):
    transport_key(key)
    return '\n'.join([
        'DOMAINS = [' + json.dumps(domain(zone)) + ']', 'PROTOCOL_TYPE = "TCP"',
        'LISTEN_IP = "127.0.0.1"', 'LISTEN_PORT = ' + str(port),
        'DATA_ENCRYPTION_METHOD = 5', 'ENCRYPTION_KEY = ' + json.dumps(key),
        'LOCAL_DNS_ENABLED = false', 'LOCAL_DNS_CACHE_PERSIST_TO_FILE = false',
        'AUTO_SAVE_RANKED_RESOLVERS = false', 'RESOLVER_BALANCING_STRATEGY = 9',
        'PACKET_DUPLICATION_COUNT = 2', 'SETUP_PACKET_DUPLICATION_COUNT = 2',
        'BASE_ENCODE_DATA = false', 'UPLOAD_COMPRESSION_TYPE = 0', 'DOWNLOAD_COMPRESSION_TYPE = 0',
        'RX_TX_WORKERS = 4', 'TUNNEL_PROCESS_WORKERS = 6', 'MAX_ACTIVE_RESOLVERS = 15',
        'MICRO_BURST_PACKET_COUNT = 8', 'LOG_LEVEL = "ERROR"', ''])


def bundled_build():
    if platform.machine().lower() not in ('amd64', 'x86_64'):
        raise ValueError('Bundled build requires Linux amd64')
    package = ROOT / 'masterdns-prebuilt'
    pin = json.loads((package / 'pin.json').read_text())
    archive = package / 'linux-amd64.zip'
    expected = {'masterdns-server', 'masterdns-client', 'frimps-dns-dispatch', 'LICENSE.txt', 'THIRD_PARTY_NOTICES.txt', 'BUILD.txt'}
    if pin.get('commit') != COMMIT or set(pin['files']) != expected or d.sha(archive) != pin['archiveSHA256']:
        raise ValueError('MasterDNS prebuilt manifest/archive integrity failed')
    destination = Path('/var/cache/frimps-masterdns') / pin['archiveSHA256'][:16]
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    with zipfile.ZipFile(archive) as z:
        if set(z.namelist()) != expected or len(z.namelist()) != len(expected):
            raise ValueError('Unexpected archive entries')
        for name, digest in pin['files'].items():
            body = z.read(name)
            if hashlib.sha256(body).hexdigest() != digest:
                raise ValueError('Prebuilt file checksum failed: ' + name)
            d.atomic(destination / name, body, 0o644 if name.endswith('.txt') else 0o755)
    return destination


def record():
    data = json.loads(STATE.read_text())
    if data.get('owner') != 'eng-masterdns' or data.get('schema') != 1:
        raise ValueError('Unrecognized MasterDNS state')
    for name, digest in data['installed'].items():
        path = Path(name)
        if path.is_symlink() or not path.is_file() or d.sha(path) != digest:
            raise ValueError('Managed MasterDNS file changed: ' + name)
    return data


def probe(data, resolver):
    key = transport_key(KEY.read_text().strip())
    with tempfile.TemporaryDirectory(prefix='eng-masterdns-') as temp:
        folder = Path(temp)
        with socket.socket() as allocation:
            allocation.bind(('127.0.0.1', 0))
            port = allocation.getsockname()[1]
        (folder / 'client.toml').write_text(client_config(data['domain'], key, port))
        (folder / 'resolvers.txt').write_text(resolver + '\n')
        (folder / 'client.toml').chmod(0o600)
        # Logs can contain transport metadata: retain neither stdout nor stderr.
        child = subprocess.Popen([str(CLIENT), '-config', str(folder / 'client.toml'),
                                  '-resolvers', str(folder / 'resolvers.txt')], cwd=folder,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 35
            while True:
                if child.poll() is not None:
                    raise ValueError('MasterDNS probe client exited')
                try:
                    stream = socket.create_connection(('127.0.0.1', port), timeout=.5)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ValueError('MasterDNS client listener timeout')
                    time.sleep(.1)
            with stream:
                stream.settimeout(30)
                stream.sendall(b'SSH-2.0-ENG-MasterDNS-probe\r\n')
                banner = bytearray()
                while len(banner) < 255 and not banner.endswith(b'\n'):
                    chunk = stream.recv(1)
                    if not chunk:
                        break
                    banner.extend(chunk)
                if not banner.startswith(b'SSH-2.0-') or not banner.endswith(b'\n'):
                    raise ValueError('MasterDNS encrypted stream did not reach raw SSH22')
                d.mod('dnstt-probe').close_ssh_probe(stream, identified=True)
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def audit():
    data = record()
    if data['phase'] != 'active':
        raise ValueError('Interrupted install: rollback ' + data['backup'])
    dispatch = json.loads(d.STATE.read_text())
    d.audit_record(dispatch)
    config = json.loads(d.CONFIG.read_text())
    wanted = {'domain': data['domain'], 'target': PRIVATE}
    if len(config['routes']) != 3 or config['routes'][-1] != wanted:
        raise ValueError('MasterDNS route changed')
    d.run('systemctl', 'is-enabled', '--quiet', 'frimps-masterdns.service')
    d.run('systemctl', 'is-active', '--quiet', 'frimps-masterdns.service')
    d.wait_owned('frimps-masterdns.service', PRIVATE)
    if host_pin() != data['sshHostKeyPin']:
        raise ValueError('SSH22 host key changed; do not silently re-export a new pin')
    probe(data, dispatch['listen'])
    print('MasterDNS, DNSTT/VayDNS backend and Slipstream encrypted SSH streams verified; account login/browsing not tested.')


def export():
    data = record()
    if data['phase'] != 'active' or host_pin() != data['sshHostKeyPin']:
        raise ValueError('Installation or SSH host pin needs review')
    profile = dict(domain=data['domain'], encryptionMethod=5,
                   encryptionKey=transport_key(KEY.read_text().strip()),
                   sshHostKeyPin=data['sshHostKeyPin'], user='', password='')
    print(json.dumps({'schema': 1, 'type': 'eng-masterdns-server', 'commit': COMMIT,
        'family': 'masterdns', 'appMode': 17, 'runtimeMode': 94,
        'genServerTemplate': {'MasterDnsProfile': json.dumps(profile)},
        'genTweakTemplate': {'MasterDnsResolvers': '8.8.8.8:53\n1.1.1.1:53'},
        'templateOnly': True, 'containsSecretTransportKey': True,
        'credentialInstructions': 'Fill existing SSH user/password in Gen, or retain root SSHAccountBundle certificate policy and leave password empty. Keep this export private.'}, indent=2))


def rollback(path, internal=False):
    path = Path(path).resolve(strict=True)
    if BACKUPS.resolve() not in path.parents:
        raise ValueError('Use a managed MasterDNS backup')
    saved = json.loads((path / 'transaction.json').read_text())
    if set(saved['files']) != {str(p) for p in FILES}:
        raise ValueError('Invalid backup file list')
    for meta in saved['files'].values():
        if meta is not None and (not re.fullmatch(r'[0-9]+', meta['file']) or d.sha(path / meta['file']) != meta['sha256']):
            raise ValueError('Backup checksum failed; no service stopped')
    if not internal:
        if not STATE.exists():
            for name, meta in saved['files'].items():
                target = Path(name)
                if (meta is None and target.exists()) or (meta is not None and (not target.is_file() or d.sha(target) != meta['sha256'])):
                    raise ValueError('No active state and previous topology differs; inspect before rollback')
            d.audit_record(json.loads(d.STATE.read_text()))
            print('MasterDNS already rolled back; no service changed.')
            return
        data = record()
        if data['backup'] != str(path):
            raise ValueError('Backup does not match installation')
        d.unchanged(saved['protected'])
        if data['phase'] == 'active':
            d.audit_record(json.loads(d.STATE.read_text()), streams=False)
    d.run('systemctl', 'stop', 'frimps-dns-dispatch.service', 'frimps-masterdns.service', check=False)
    d.run('systemctl', 'disable', 'frimps-masterdns.service', check=False)
    for name, meta in saved['files'].items():
        target = Path(name)
        if meta is None:
            if target.exists():
                target.unlink()
        else:
            d.atomic(target, (path / meta['file']).read_bytes(), meta['mode'])
    d.run('systemctl', 'daemon-reload')
    d.run('systemctl', 'restart', 'frimps-dns-dispatch.service')
    d.audit_record(json.loads(d.STATE.read_text()))
    print('Previous two-route dispatcher restored; MasterDNS removed. DNSTT and Slipstream identities retained.')


def unit_text():
    return f'''# ENG-MASTERDNS-v1
[Unit]
Description=ENG MasterDNS to existing OpenSSH22
After=network-online.target ssh.service
[Service]
DynamicUser=yes
LoadCredential=transport.key:{KEY}
LoadCredential=server.toml:{CONFIG}
ExecStart={BINARY} -config ${{CREDENTIALS_DIRECTORY}}/server.toml -nowait
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET
LimitNOFILE=4096
MemoryMax=256M
Environment=GOMEMLIMIT=192MiB
TasksMax=128
[Install]
WantedBy=multi-user.target
'''


def install(args):
    zone = domain(args.domain)
    if STATE.exists():
        if record()['domain'] != zone:
            raise ValueError('Existing MasterDNS domain differs')
        audit()
        return
    for path in (UNIT, BINARY, CLIENT, KEY, CONFIG):
        if path.exists() or path.is_symlink():
            raise ValueError('Unmanaged path: ' + str(path))
    dispatch = json.loads(d.STATE.read_text())
    d.audit_record(dispatch)
    config = json.loads(d.CONFIG.read_text())
    if len(config['routes']) != 2 or config['listen'] != dispatch['listen']:
        raise ValueError('Requires an audited existing DNSTT/Slipstream two-route dispatcher')
    if any(zone == r['domain'] or zone.endswith('.' + r['domain']) or r['domain'].endswith('.' + zone) for r in config['routes']):
        raise ValueError('MasterDNS zone overlaps an existing tunnel')
    d.free(PRIVATE)  # Exact loopback UDP bind only; no public53/TCP53 takeover.
    build = bundled_build()
    config['routes'].append({'domain': zone, 'target': PRIVATE})
    with tempfile.TemporaryDirectory() as temp:
        test = Path(temp) / 'dispatcher.json'
        test.write_text(json.dumps(config))
        d.run(build / 'frimps-dns-dispatch', '--config', test, '--check')
    pin = host_pin()
    unit = unit_text()
    BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = BACKUPS / (time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:8])
    backup.mkdir(mode=0o700)
    saved = {'protected': d.protected(), 'files': {}}
    for i, path in enumerate(FILES):
        if path.is_symlink():
            raise ValueError('Refusing symlink: ' + str(path))
        if path.exists():
            shutil.copyfile(path, backup / str(i))
            (backup / str(i)).chmod(0o600)
            saved['files'][str(path)] = {'file': str(i), 'mode': path.stat().st_mode & 0o777, 'sha256': d.sha(path)}
        else:
            saved['files'][str(path)] = None
    (backup / 'transaction.json').write_text(json.dumps(saved))
    print('Backup: ' + str(backup), flush=True)
    data = dict(schema=1, owner='eng-masterdns', domain=zone, sshHostKeyPin=pin,
                backup=str(backup), phase='preparing', installed={})
    d.atomic(STATE, json.dumps(data).encode(), 0o600)
    try:
        bodies = [(BINARY, (build / 'masterdns-server').read_bytes(), 0o755),
                  (CLIENT, (build / 'masterdns-client').read_bytes(), 0o755),
                  (KEY, secrets.token_hex(16).encode(), 0o600), (UNIT, unit.encode(), 0o644),
                  (CONFIG, server_config(zone, '/run/credentials/frimps-masterdns.service/transport.key').encode(), 0o600)]
        for path, body, mode in bodies:
            d.atomic(path, body, mode)
        d.run('systemctl', 'daemon-reload')
        d.run('systemctl', 'enable', '--now', 'frimps-masterdns.service')
        d.wait_owned('frimps-masterdns.service', PRIVATE)
        probe(data, PRIVATE)  # Prove private backend before public cutover.
        d.run('systemctl', 'stop', 'frimps-dns-dispatch.service')
        d.atomic(d.BINARY, (build / 'frimps-dns-dispatch').read_bytes(), 0o755)
        d.atomic(d.CONFIG, json.dumps(config, indent=2).encode())
        for path in (d.BINARY, d.CONFIG):
            dispatch['installed'][str(path)] = d.sha(path)
        d.atomic(d.STATE, json.dumps(dispatch, indent=2).encode(), 0o600)
        data['installed'] = {str(p): d.sha(p) for p in (UNIT, BINARY, CLIENT, KEY, CONFIG)}
        data['phase'] = 'active'
        d.atomic(STATE, json.dumps(data, indent=2).encode(), 0o600)
        d.run('systemctl', 'restart', 'frimps-dns-dispatch.service')
        audit()
    except BaseException:
        rollback(backup, internal=True)
        raise
    print('Delegate ' + zone + ' with an NS record to this VPS DNS-only hostname. Public UDP53 is unchanged.')
    print('Rollback: bash ./masterdns-manage.sh rollback ' + str(backup))
    print('Private Gen export: bash ./masterdns-manage.sh export (contains a SECRET transport key).')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('install').add_argument('--domain', required=True)
    for action in ('audit', 'export'):
        sub.add_parser(action)
    sub.add_parser('rollback').add_argument('backup')
    args = parser.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise ValueError('Run as root on Linux')
    os.umask(0o077)
    import fcntl
    # Same lock as dispatcher migration, preventing concurrent topology edits.
    with open('/run/lock/frimps-dns-dispatch.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == 'install':
            install(args)
        elif args.action == 'audit':
            audit()
        elif args.action == 'export':
            export()
        else:
            rollback(args.backup)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit('MasterDNS: ' + str(error))
