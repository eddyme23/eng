#!/usr/bin/env python3
"""Explicit, backed-up IPv4 UDP53 dispatcher migration; never a fresh-install default."""
import argparse
import contextlib
import hashlib
import importlib.util
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parent
STATE = Path('/etc/frimps-v6/dns-dispatch-state.json')
CONFIG = Path('/etc/frimps-dns-dispatch/config.json')
DROPIN = Path('/etc/systemd/system/frimps-slowdns.service.d/50-dns-dispatch.conf')
UNIT = Path('/etc/systemd/system/frimps-dns-dispatch.service')
SLIPUNIT = Path('/etc/systemd/system/frimps-slipstream.service')
BINARY = Path('/usr/local/libexec/frimps-dns-dispatch')
BACKUPS = Path('/var/backups/frimps-v6/dns-dispatch')
SLOW = '127.0.0.1:15353'


def mod(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), ROOT / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def run(*args, timeout=30, check=True):
    return subprocess.run(list(map(str, args)), text=True, capture_output=True, timeout=timeout, check=check)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def atomic(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError('Refusing symlink: ' + str(path))
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(data)
    temporary.chmod(mode)
    temporary.replace(path)


def unit_quote(value):
    return '"' + str(value).replace('%', '%%').replace('\\', '\\\\').replace('"', '\\"') + '"'


def parse_slow(text):
    starts = re.findall(r'^ExecStart=(.+)$', text, re.M)
    if len(starts) != 1 or '\\' in starts[0]:
        raise ValueError('SlowDNS must have one recognized, uncontinued ExecStart and no ExecStart overrides.')
    line = starts[0]
    match = re.fullmatch(r'(/etc/slowdns/sldns-server\s+.+?\s+-udp\s+)([0-9.]+):53(\s+-privkey-file\s+/etc/slowdns/server.key\s+([a-zA-Z0-9.-]+)\s+127\.0\.0\.1:22)', line)
    if not match:
        raise ValueError('Unrecognized SlowDNS unit; no automatic listener change attempted.')
    ip = ipaddress.ip_address(match[2])
    if ip.version != 4 or ip.is_loopback or ip.is_unspecified:
        raise ValueError('Migration supports an existing specific IPv4 UDP53 listener only.')
    return {'listen': str(ip) + ':53', 'domain': mod('slipstream-test').domain(match[4]),
            'exec': line, 'privateExec': match[1] + SLOW + match[3]}


def free(endpoint):
    host, port = endpoint.rsplit(':', 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((host, int(port)))
        except OSError as error:
            raise ValueError(f'Cannot bind required UDP listener {endpoint}: {error.strerror}') from error


def owned(unit, endpoint):
    host, port = endpoint.rsplit(':', 1)
    pid = run('systemctl', 'show', unit, '-p', 'MainPID', '--value').stdout.strip()
    rows = run('ss', '-H', '-O', '-lunpe', 'sport = :' + port).stdout.splitlines()
    return pid not in ('', '0') and any(len(row.split()) >= 5 and row.split()[3] == endpoint and
        set(re.findall(r'pid=(\d+)', row)) == {pid} for row in rows)


def wait_owned(unit, endpoint):
    for _ in range(30):
        if owned(unit, endpoint):
            return
        time.sleep(.1)
    raise ValueError(unit + ' does not own ' + endpoint)


def protected():
    paths = [Path('/etc/slowdns/server.key'), Path('/etc/slowdns/server.pub'),
             Path('/etc/systemd/system/frimps-slowdns.service'), Path('/etc/frimps-v6/slowdns.env')]
    return {str(path): sha(path) if path.exists() else None for path in paths}


def unchanged(record):
    if record != protected():
        raise ValueError('SlowDNS identity, base unit or MTU environment changed; stopping migration.')


def dispatcher_unit():
    return f'''[Unit]
Description=ENG DNS domain dispatcher for SlowDNS and Slipstream
Wants=network-online.target frimps-slowdns.service frimps-slipstream.service
After=network-online.target frimps-v6-udp-routing.service frimps-slowdns.service frimps-slipstream.service
[Service]
DynamicUser=yes
ExecStart={BINARY} --config {CONFIG}
Restart=on-failure
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET
LimitNOFILE=16384
[Install]
WantedBy=multi-user.target
'''


def slip_unit(directory, config):
    command = ' '.join(map(unit_quote, mod('slipstream-test').server_command(directory, config)))
    return f'''[Unit]
Description=ENG Slipstream DNS transport to existing OpenSSH
Wants=network-online.target
After=network-online.target ssh.service
[Service]
ExecStart={command}
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths={unit_quote(directory)}
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6
LimitNOFILE=16384
[Install]
WantedBy=multi-user.target
'''


def probe_slipstream(candidate, resolver=None):
    slip = mod('slipstream-test')
    args = argparse.Namespace(directory=str(candidate), resolver=resolver)
    for delay in (2, 5, 10, None):
        try:
            return slip.probe(args)
        except slip.MissingSSHBanner:
            if delay is None:
                raise
            print('Slipstream probe closed before the SSH banner. Retrying.', file=sys.stderr)
            time.sleep(delay)


def encrypted_checks(record):
    # Both streams must reach raw SSH, not just return a synthetic DNS answer.
    client = mod('slowdns-audit-check').verified_client()
    probe = mod('dnstt-probe')
    for attempt in range(3):
        try:
            probe.probe(client, domain=record['slowDomain'], keys=Path('/etc/slowdns'),
                        resolver=record['listen'], ssh_target='127.0.0.1:22', transport='udp', timeout=20)
            break
        except RuntimeError as error:
            if attempt == 2 or not isinstance(error.__cause__, probe.MissingSSHBanner):
                raise
            print('DNSTT probe closed before the SSH banner. Retrying.', file=sys.stderr)
            time.sleep(attempt + 1)
    probe_slipstream(record['candidate'], record['listen'])


def audit_record(record, streams=True):
    unchanged(record['protected'])
    for path, expected in record['installed'].items():
        if not Path(path).is_file() or sha(Path(path)) != expected:
            raise ValueError('Managed dispatcher file changed: ' + path)
    for unit, endpoint in [('frimps-slowdns.service', SLOW),
                           ('frimps-slipstream.service', record['slipListen']),
                           ('frimps-dns-dispatch.service', record['listen'])]:
        run('systemctl', 'is-enabled', '--quiet', unit)
        run('systemctl', 'is-active', '--quiet', unit)
        wait_owned(unit, endpoint)
    if streams:
        encrypted_checks(record)
    print('Dispatcher and both private backends verified; account login/browsing not measured.')


def rollback(backup, internal=False):
    if Path('/etc/frimps-v6/masterdns.json').exists():
        raise ValueError('Roll back MasterDNS with masterdns-manage.sh before removing its underlying dispatcher.')
    backup = Path(backup).resolve(strict=True)
    if BACKUPS.resolve() not in backup.parents:
        raise ValueError('Rollback must name a managed dispatcher backup.')
    saved = json.loads((backup / 'transaction.json').read_text())
    allowed = {str(path) for path in (DROPIN, CONFIG, UNIT, SLIPUNIT, BINARY, STATE)}
    if set(saved['files']) != allowed:
        raise ValueError('Backup file list does not match this migration.')
    if not internal:
        if not STATE.exists():
            if not any(path.exists() for path in (DROPIN, UNIT, SLIPUNIT, CONFIG, BINARY)):
                wait_owned('frimps-slowdns.service', saved['listen'])
                print('Dispatcher already rolled back; no service changed.')
                return
            raise ValueError('No active migration state; inspect partial installation before rollback.')
        record = json.loads(STATE.read_text())
        if Path(record['backup']) != backup:
            raise ValueError('Backup does not belong to current dispatcher migration.')
        for path, expected in record['installed'].items():
            if not Path(path).exists() and record.get('phase') == 'preparing':
                continue
            if not Path(path).exists() or sha(Path(path)) != expected:
                raise ValueError('Managed migration file changed; review before rollback: ' + path)
    for item in saved['files'].values():
        if item is not None and sha(backup / item['file']) != item['sha256']:
            raise ValueError('Backup checksum mismatch; no service stopped.')
    if not internal:
        unchanged(saved['protected'])
    # Restrict all changes to the new dispatcher/Slipstream units and own drop-in.
    for unit in ('frimps-dns-dispatch.service', 'frimps-slipstream.service'):
        run('systemctl', 'disable', '--now', unit, check=False)
    for path, item in saved['files'].items():
        target = Path(path)
        if item is None:
            if target.exists():
                target.unlink()
        else:
            source = backup / item['file']
            if sha(source) != item['sha256']:
                raise ValueError('Backup checksum mismatch.')
            atomic(target, source.read_bytes(), item['mode'])
    run('systemctl', 'daemon-reload')
    run('systemctl', 'restart', 'frimps-slowdns.service')
    wait_owned('frimps-slowdns.service', saved['listen'])
    unchanged(saved['protected'])
    run(sys.executable, ROOT / 'slowdns-audit-check.py', 'stream', timeout=45)
    print('Restored original SlowDNS public UDP53 listener. Separate Slipstream identity retained.')


def reserves_dns(policy):
    # The UDPx reservation adds1707 without changing UDP53 ownership. Accept
    # only the two known direct-port sets, irrespective of nft output ordering.
    for body in re.findall(r'udp dport\s+\{([^{}]+)\}\s+accept',policy):
        tokens=[token.strip() for token in body.split(',')]
        if all(token.isdecimal() for token in tokens):
            ports={int(token) for token in tokens}
            if ports in ({53,443,1194,4000},{53,443,1194,1707,4000}):return True
    return False


def apply(args):
    if STATE.exists():
        record = json.loads(STATE.read_text())
        if record.get('phase') != 'active':
            raise ValueError('Interrupted migration; run dns-dispatch.sh rollback ' + record['backup'])
        if str(Path(args.candidate).resolve()) != record['candidate']:
            raise ValueError('Different candidate requested; rollback before changing topology.')
        audit_record(record)
        return  # Idempotent; no restart of healthy existing installation.
    for path in (DROPIN, CONFIG, UNIT, SLIPUNIT, BINARY):
        if path.exists() or path.is_symlink():
            raise ValueError('Existing unmanaged migration file; refusing overwrite: ' + str(path))
    for unit in ('frimps-dns-dispatch.service', 'frimps-slipstream.service'):
        if run('systemctl', 'cat', unit, check=False).returncode == 0:
            raise ValueError('Existing unit is not owned by this migration: ' + unit)
    installed_health = Path('/usr/local/lib/frimps-v6/service-health-v6.sh')
    if installed_health.exists() and sha(installed_health) != sha(ROOT / 'service-health-v6.sh'):
        raise ValueError('Refresh the installed menu/health helpers before migration: bash ./refresh-menu-v6.sh')
    run('systemctl', 'is-enabled', '--quiet', 'frimps-slowdns.service')
    run('systemctl', 'is-active', '--quiet', 'frimps-slowdns.service')
    slow = parse_slow(run('systemctl', 'cat', 'frimps-slowdns.service').stdout)
    wait_owned('frimps-slowdns.service', slow['listen'])
    candidate, slip = mod('slipstream-test').load(args.candidate)
    if str(candidate).startswith('/root/') or any(ch.isspace() for ch in str(candidate)):
        raise ValueError('Stage candidate in /var/lib/frimps-slipstream-test, not /root or a path with whitespace.')
    if slip['listen'] != '127.0.0.1:5300':
        raise ValueError('This migration requires staged Slipstream at 127.0.0.1:5300.')
    if slow['domain'] == slip['domain'] or slow['domain'].endswith('.' + slip['domain']) or slip['domain'].endswith('.' + slow['domain']):
        raise ValueError('Use separate, non-overlapping tunnel domains.')
    binary = Path(args.dispatcher).resolve(strict=True)
    if sha(binary) != args.dispatcher_sha256 or binary.read_bytes()[:4] != b'\x7fELF':
        raise ValueError('Dispatcher checksum or Linux ELF mismatch.')
    free(SLOW)
    free(slip['listen'])
    # Fail on legacy rules before touching services. Never rewrite unrelated tables.
    result = run('bash', ROOT / 'retire-iptables-rules.sh', '--check', check=False)
    if result.returncode not in (0, 2):
        raise ValueError('Retire obsolete ENG UDP rules before migration; no firewall rules changed here.')
    policy = run('nft', 'list', 'table', 'ip', 'frimps_v6_udp').stdout
    if not reserves_dns(policy):
        raise ValueError('Managed native firewall must already reserve UDP53.')
    record = {'schema': 1, 'listen': slow['listen'], 'slowDomain': slow['domain'],
              'slipDomain': slip['domain'], 'slipListen': slip['listen'],
              'candidate': str(candidate), 'protected': protected()}
    # Require existing SlowDNS encrypted health before making changes.
    run(sys.executable, ROOT / 'slowdns-audit-check.py', 'stream', '--domain', slow['domain'], timeout=45)
    config = {'listen': record['listen'], 'routes': [
        {'domain': slow['domain'], 'target': SLOW}, {'domain': slip['domain'], 'target': slip['listen']}]}
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as handle:
        json.dump(config, handle)
        temporary = Path(handle.name)
    try:
        run(binary, '--config', temporary, '--check')
    finally:
        temporary.unlink()
    if CONFIG.parent.exists() and CONFIG.parent.stat().st_mode & 0o005 != 0o005:
        raise ValueError('Dispatcher configuration directory must permit read/traverse for DynamicUser; no permissions changed.')
    BACKUPS.mkdir(parents=True, mode=0o700, exist_ok=True)
    backup = BACKUPS / (time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:8])
    backup.mkdir(mode=0o700)
    saved = {'listen': record['listen'], 'protected': record['protected'], 'files': {}}
    for i, path in enumerate((DROPIN, CONFIG, UNIT, SLIPUNIT, BINARY, STATE)):
        if path.exists():
            name = str(i)
            shutil.copyfile(path, backup / name)
            saved['files'][str(path)] = {'file': name, 'mode': path.stat().st_mode & 0o777, 'sha256': sha(path)}
        else:
            saved['files'][str(path)] = None
    (backup / 'transaction.json').write_text(json.dumps(saved, indent=2))
    print('Backup: ' + str(backup), flush=True)
    contents = {BINARY: (binary.read_bytes(), 0o755),
                CONFIG: ((json.dumps(config, indent=2) + '\n').encode(), 0o644),
                SLIPUNIT: (slip_unit(candidate, slip).encode(), 0o644),
                UNIT: (dispatcher_unit().encode(), 0o644),
                DROPIN: (('[Service]\nExecStart=\nExecStart=' + slow['privateExec'] + '\n').encode(), 0o644)}
    record.update(backup=str(backup), phase='preparing',
                  installed={str(path): hashlib.sha256(value[0]).hexdigest() for path, value in contents.items()})
    # Durable marker makes a killed/interrupted migration explicitly recoverable.
    atomic(STATE, (json.dumps(record, indent=2) + '\n').encode())
    try:
        if not CONFIG.parent.exists():
            CONFIG.parent.mkdir(mode=0o755, parents=True)
            CONFIG.parent.chmod(0o755)
        for path in (BINARY, CONFIG, SLIPUNIT, UNIT):
            atomic(path, *contents[path])
        # Slipstream starts and passes an encrypted probe before SlowDNS moves.
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', '--now', 'frimps-slipstream.service')
        wait_owned('frimps-slipstream.service', slip['listen'])
        probe_slipstream(candidate)
        # Enable dispatcher boot ownership before moving the SlowDNS listener.
        run('systemctl', 'enable', 'frimps-dns-dispatch.service')
        atomic(DROPIN, *contents[DROPIN])
        run('systemctl', 'daemon-reload')
        run('systemctl', 'restart', 'frimps-slowdns.service')
        wait_owned('frimps-slowdns.service', SLOW)
        run('systemctl', 'enable', '--now', 'frimps-dns-dispatch.service')
        # State becomes visible to audit helpers before public stream validation.
        audit_record(record)
        record['phase'] = 'active'
        atomic(STATE, (json.dumps(record, indent=2) + '\n').encode())
    except BaseException:
        print('Migration failed; restoring original SlowDNS listener.', file=sys.stderr)
        rollback(backup, internal=True)
        raise
    print('Both domains share public UDP53. Verify delegated DNS records and real app login/browsing.')
    print('Rollback: bash ./dns-dispatch.sh rollback ' + str(backup))


def export(record):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        mod('slipstream-test').export(argparse.Namespace(directory=record['candidate']))
    data = json.loads(output.getvalue())
    data.update(type='eng-slipstream-server', resolver=record['listen'],
                scope='Public authoritative endpoint; NS delegation required for recursive resolvers')
    data['genTweakTemplate']['SlipstreamResolver'] = record['listen']
    data['recursiveResolverInstructions'] = 'For recursive mode use your carrier resolver IPv4:53 and SlipstreamResolverMode=recursive after delegating the Slipstream domain.'
    print(json.dumps(data, indent=2))


def main():
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    install = sub.add_parser('apply')
    install.add_argument('--candidate', default='/var/lib/frimps-slipstream-test')
    install.add_argument('--dispatcher', required=True)
    install.add_argument('--dispatcher-sha256', required=True)
    sub.add_parser('audit')
    sub.add_parser('export')
    undo = sub.add_parser('rollback')
    undo.add_argument('backup')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run as root on the target Linux VPS.')
    with open('/run/lock/frimps-dns-dispatch.lock', 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            if args.action == 'apply':
                apply(args)
            elif args.action == 'audit':
                audit_record(json.loads(STATE.read_text()))
            elif args.action == 'export':
                export(json.loads(STATE.read_text()))
            else:
                rollback(args.backup)
            return 0
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            print('DNS dispatcher: ' + str(error), file=sys.stderr)
            return 1


if __name__ == '__main__':
    sys.exit(main())
