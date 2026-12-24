#!/usr/bin/env python3
"""Opt-in pinned Slipstream-to-OpenSSH candidate. No production mutation."""
import argparse
import hashlib
import importlib.util
import ipaddress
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

PIN = '7de506b222c83ae97a19a618e33fe26899af1bd5'
PICO = 'd4a865c54929cfeb2a61902a0340b8758ad5492e'
FILES = ('slipstream-server', 'slipstream-client')


def domain(value):
    value = value.lower().rstrip('.')
    labels = value.split('.')
    if len(value) > 200 or len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels):
        raise ValueError('Use a DNS tunnel domain with ASCII labels (maximum 200 characters).')
    return value


def endpoint(value):
    host, port = value.rsplit(':', 1)
    address = ipaddress.ip_address(host)
    # Deliberately isolated. Public UDP53/coexistence requires a separate rollout.
    if address.version != 4 or not address.is_loopback or not 1024 <= int(port) <= 65535:
        raise ValueError('Test listener must be an IPv4 loopback address on an unprivileged port.')
    return str(address), int(port)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked_build(path):
    path = Path(path).resolve(strict=True)
    manifest = json.loads((path / 'build.json').read_text())
    if manifest.get('commit') != PIN or manifest.get('picoquicCommit') != PICO:
        raise ValueError('Build does not match the audited candidate upstream/submodule pins.')
    for name in FILES:
        binary = path / name
        if binary.is_symlink() or not binary.is_file() or digest(binary) != manifest.get('sha256', {}).get(name):
            raise ValueError('Missing or changed candidate binary: ' + name)
        if binary.read_bytes()[:4] != b'\x7fELF':
            raise ValueError('A Linux ELF candidate binary is required: ' + name)
    return path, manifest


def execute(*args, timeout=15):
    return subprocess.check_output(list(map(str, args)), text=True, stderr=subprocess.PIPE, timeout=timeout)


def cert_pair(directory):
    cert, key = directory / 'server.pem', directory / 'server.key'
    if cert.exists() != key.exists():
        raise ValueError('Incomplete Slipstream identity; restore the missing file, do not regenerate.')
    if not cert.exists():
        execute('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                '-nodes', '-days', '3650', '-keyout', key, '-out', cert, '-subj', '/CN=eng-slipstream-test')
    cert_pub = execute('openssl', 'x509', '-in', cert, '-pubkey', '-noout').strip()
    key_pub = execute('openssl', 'pkey', '-in', key, '-pubout').strip()
    if cert_pub != key_pub:
        raise ValueError('Slipstream certificate and key do not match.')
    execute('openssl', 'x509', '-in', cert, '-checkend', '0', '-noout')
    key.chmod(0o600)


def prepare(args):
    build, manifest = checked_build(args.build)
    ns = domain(args.domain)
    host, port = endpoint(args.listen)
    directory = Path(args.directory).absolute()
    if directory.is_symlink():
        raise ValueError('Test directory must not be a symlink.')
    # Never overwrite an existing stage: preserves the exact staged binary/identity.
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        directory.chmod(0o700)
        for name in FILES:
            shutil.copyfile(build / name, directory / name)
            (directory / name).chmod(0o700)
        cert_pair(directory)
        config = {'schema': 1, 'implementation': 'mygod-slipstream-rust', 'commit': PIN,
                  'domain': ns, 'listen': host + ':' + str(port), 'sshTarget': '127.0.0.1:22',
                  'sha256': manifest['sha256'], 'certificateSHA256': digest(directory / 'server.pem')}
        (directory / 'config.json').write_text(json.dumps(config, indent=2) + '\n')
        (directory / 'build.json').write_text(json.dumps(manifest, indent=2) + '\n')
    except Exception:
        # Retain partial stage for review/recovery; no existing production files touched.
        print('Partial candidate retained at ' + str(directory), file=sys.stderr)
        raise
    print('Prepared isolated candidate at ' + str(directory) + '; no listener or service started.')


def load(directory):
    directory, _ = checked_build(directory)
    config = json.loads((directory / 'config.json').read_text())
    config['domain'] = domain(config['domain'])
    endpoint(config['listen'])
    if config.get('commit') != PIN or config.get('sshTarget') != '127.0.0.1:22':
        raise ValueError('Candidate configuration changed; SSH backend must remain loopback TCP22.')
    if digest(directory / 'server.pem') != config.get('certificateSHA256'):
        raise ValueError('Pinned server certificate changed.')
    cert_pair(directory)
    return directory, config


def server_command(directory, config):
    host, port = endpoint(config['listen'])
    return [str(directory / 'slipstream-server'), '--dns-listen-host', host,
            '--dns-listen-port', str(port), '--domain', config['domain'],
            '--target-address', '127.0.0.1:22', '--cert', str(directory / 'server.pem'),
            '--key', str(directory / 'server.key'), '--reset-seed', str(directory / 'reset-seed'),
            '--max-connections', '32', '--idle-timeout-seconds', '60']


def run_server(args):
    directory, config = load(args.directory)
    host, port = endpoint(config['listen'])
    # Conflict fails before the native process starts. Never stop another listener.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
        check.bind((host, port))
    print('Running isolated Slipstream -> existing OpenSSH TCP22; stop with Ctrl+C.', flush=True)
    return subprocess.call(server_command(directory, config))


class MissingSSHBanner(ValueError):
    """A Slipstream connection closed without an SSH identification banner."""


def probe(args):
    directory, config = load(args.directory)
    # Reserve a temporary loopback TCP port then immediately hand it to native client.
    with socket.socket() as check:
        check.bind(('127.0.0.1', 0))
        port = check.getsockname()[1]
    command = [str(directory / 'slipstream-client'), '--tcp-listen-host', '127.0.0.1',
               '--tcp-listen-port', str(port), '--domain', config['domain'],
               '--authoritative', getattr(args, 'resolver', None) or config['listen'], '--cert', str(directory / 'server.pem')]
    start = time.monotonic()
    with tempfile.TemporaryFile() as logs:
        child = subprocess.Popen(command, stdout=logs, stderr=logs)
        try:
            deadline = start + 25
            while True:
                if child.poll() is not None:
                    raise ValueError('Native test client exited; check build/CLI compatibility.')
                try:
                    stream = socket.create_connection(('127.0.0.1', port), timeout=1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ValueError('Native client did not open its loopback TCP listener.')
                    time.sleep(.1)
            with stream:
                stream.settimeout(max(1, deadline - time.monotonic()))
                stream.sendall(b'SSH-2.0-eng-slipstream-probe\r\n')
                banner = bytearray()
                while b'\n' not in banner and len(banner) < 256:
                    data = stream.recv(1)
                    if not data:
                        break
                    banner.extend(data)
                if not banner.startswith(b'SSH-2.0-'):
                    raise MissingSSHBanner('Encrypted Slipstream stream did not return a raw SSH banner.')
                spec = importlib.util.spec_from_file_location('dnstt_probe', Path(__file__).with_name('dnstt-probe.py'))
                probe_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(probe_module)
                probe_module.close_ssh_probe(stream, identified=True)
            print(json.dumps({'result': 'strict-pinned QUIC/DNS stream reaches raw SSH',
                              'seconds': round(time.monotonic() - start, 3),
                              'passwordLogin': 'not tested', 'certificateLogin': 'not tested',
                              'browsing': 'not tested'}))
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def export(args):
    directory, config = load(args.directory)
    certificate = (directory / 'server.pem').read_text()
    # Gen encrypts this JSON string. Credentials are entered in Gen or supplied
    # by the existing root SSHAccountBundle policy; never read server account DBs.
    profile = {'domain': config['domain'], 'serverCertificatePEM': certificate,
               'user': '', 'password': ''}
    print(json.dumps({'schema': 1, 'type': 'eng-slipstream-test-server', 'commit': PIN,
                      'domain': config['domain'], 'resolverTransport': 'udp',
                      'resolverMode': 'authoritative', 'resolver': config['listen'],
                      'serverCertificatePEM': certificate,
                      'appMode': 15, 'runtimeMode': 92, 'family': 'slipstream',
                      'genServerTemplate': {'SlipstreamProfile': json.dumps(profile)},
                      'genTweakTemplate': {'SlipstreamResolver': config['listen'],
                                           'SlipstreamResolverMode': 'authoritative'},
                      'templateOnly': True,
                      'credentialInstructions': 'Fill user/password in Gen for password mode; for certificate mode retain existing root SSHAccountBundle policy.',
                      'sshAuthentication': 'existing password or OpenSSH user certificate',
                      'scope': 'loopback test only; not a public recursive resolver endpoint'}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    stage = sub.add_parser('prepare')
    stage.add_argument('--build', required=True)
    stage.add_argument('--domain', required=True)
    stage.add_argument('--listen', default='127.0.0.1:5300')
    stage.add_argument('--directory', default='/var/lib/frimps-slipstream-test')
    for action in ('run', 'probe', 'export'):
        command = sub.add_parser(action)
        command.add_argument('--directory', default='/var/lib/frimps-slipstream-test')
        if action == 'probe':
            command.add_argument('--resolver', help='Explicit dispatcher endpoint for an isolated encrypted probe')
    args = parser.parse_args()
    try:
        return {'prepare': prepare, 'run': run_server, 'probe': probe, 'export': export}[args.action](args) or 0
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print('Slipstream candidate: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
