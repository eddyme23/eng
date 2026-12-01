#!/usr/bin/env python3
"""Optional verified-prebuilt Slipstream installer; delegates reversible DNS migration."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
CACHE = Path('/var/cache/frimps-slipstream')
CANDIDATE = Path('/var/lib/frimps-slipstream-test')
STATE = Path('/etc/frimps-v6/dns-dispatch-state.json')
EXPECTED = {'slipstream/slipstream-server', 'slipstream/slipstream-client', 'slipstream/build.json',
            'slipstream/LICENSE', 'slipstream/THIRD_PARTY_NOTICES.txt', 'slipstream/source-build.patch',
            'dispatcher/frimps-dns-dispatch', 'START-HERE.txt', 'SHA256SUMS'}


def module(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), ROOT / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def sha(path):
    result = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1048576), b''):
            result.update(block)
    return result.hexdigest()


def domains(value, slow):
    value = module('slipstream-test').domain(value)
    if slow:
        slow = module('slipstream-test').domain(slow)
        if value == slow or value.endswith('.' + slow) or slow.endswith('.' + value):
            raise ValueError('Slipstream must use a separate, non-overlapping domain from SlowDNS.')
    return value


def memory_preflight():
    values = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2:
            values[parts[0].rstrip(':')] = int(parts[1])
    if values.get('MemAvailable', 0) + values.get('SwapFree', 0) < 192 * 1024:
        raise ValueError('Too little available memory/swap for optional setup. Add memory/swap, then retry; existing VPN services were not changed.')


def verified_bundle():
    pin = json.loads((ROOT / 'slipstream-prebuilt/pin.json').read_text())
    native = module('slipstream-test')
    if pin.get('target') != 'linux-amd64' or pin.get('commit') != native.PIN or pin.get('picoquicCommit') != native.PICO or pin.get('archive') != 'linux-amd64.zip':
        raise ValueError('Unrecognized prebuilt provenance.')
    archive = ROOT / 'slipstream-prebuilt/linux-amd64.zip'
    if sha(archive) != pin['archiveSHA256']:
        raise ValueError('Prebuilt archive checksum mismatch; no binaries installed.')
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        if len(names) != len(set(names)) or set(names) != EXPECTED or sum(item.file_size for item in bundle.infolist()) > 64 * 1024 * 1024:
            raise ValueError('Unexpected prebuilt archive entries or size.')
        for item in bundle.infolist():
            if stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG):
                raise ValueError('Non-regular archive entry rejected.')
        sums = {}
        for line in bundle.read('SHA256SUMS').decode('ascii').splitlines():
            match = re.fullmatch(r'([a-f0-9]{64})  (.+)', line)
            if not match or match[2] in sums:
                raise ValueError('Invalid prebuilt checksum list.')
            sums[match[2]] = match[1]
        if set(sums) != EXPECTED - {'SHA256SUMS'}:
            raise ValueError('Incomplete prebuilt checksum list.')
        for name, expected in sums.items():
            if hashlib.sha256(bundle.read(name)).hexdigest() != expected:
                raise ValueError('Prebuilt file checksum mismatch: ' + name)
        cache = CACHE / ('prebuilt-' + pin['archiveSHA256'][:16])
        if cache.is_symlink():
            raise ValueError('Prebuilt cache must not be a symlink.')
        if cache.exists():
            for name, expected in sums.items():
                path = cache / name
                if path.is_symlink() or not path.is_file() or sha(path) != expected:
                    raise ValueError('Cached prebuilt changed; refusing overwrite: ' + name)
        else:
            CACHE.mkdir(parents=True, mode=0o700, exist_ok=True)
            temporary = Path(tempfile.mkdtemp(prefix='.slipstream-', dir=CACHE))
            try:
                for name in names:
                    path = temporary / name
                    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                    path.write_bytes(bundle.read(name))
                    path.chmod(0o700 if name.endswith(('slipstream-server', 'slipstream-client', 'frimps-dns-dispatch')) else 0o600)
                temporary.replace(cache)
            finally:
                if temporary.exists():
                    shutil.rmtree(temporary)
    native.checked_build(cache / 'slipstream')
    return cache


def install(args):
    domain = domains(args.domain, args.slowdns_domain)
    if STATE.exists():
        record = json.loads(STATE.read_text())
        if record.get('slipDomain') != domain:
            raise ValueError('Slipstream is already configured with a different domain; existing setup retained.')
        subprocess.run([sys.executable, str(ROOT / 'dns-dispatch.py'), 'audit'], check=True)
        return
    memory_preflight()
    cache = verified_bundle()
    native = module('slipstream-test')
    for binary in (cache / 'slipstream/slipstream-server', cache / 'slipstream/slipstream-client'):
        subprocess.run([str(binary), '--help'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
    if CANDIDATE.exists():
        _, config = native.load(CANDIDATE)
        if config['domain'] != domain or config['listen'] != '127.0.0.1:5300':
            raise ValueError('Existing staged identity uses a different domain/listener; it was not overwritten.')
    else:
        native.prepare(argparse.Namespace(build=str(cache / 'slipstream'), domain=domain,
            listen='127.0.0.1:5300', directory=str(CANDIDATE)))
    dispatcher = cache / 'dispatcher/frimps-dns-dispatch'
    subprocess.run([sys.executable, str(ROOT / 'dns-dispatch.py'), 'apply',
                    '--candidate', str(CANDIDATE), '--dispatcher', str(dispatcher),
                    '--dispatcher-sha256', sha(dispatcher)], check=True)
    print('Slipstream setup completed. Tunnel domain: ' + domain)
    print('Delegate this domain with an NS record pointing to a DNS-only hostname for this VPS.')
    print('Server certificate for Gen: cat ' + str(CANDIDATE / 'server.pem'))
    print('Gen details: bash ./dns-dispatch.sh export')
    print('Use an existing SSH password or certificate account; no extra account was created.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--domain', required=True)
    parser.add_argument('--slowdns-domain', default='')
    parser.add_argument('--check-domain', action='store_true')
    args = parser.parse_args()
    try:
        domains(args.domain, args.slowdns_domain)
        if args.check_domain:
            return 0
        if sys.platform != 'linux' or platform.machine() not in ('x86_64', 'amd64') or os.geteuid() != 0:
            raise ValueError('Optional prebuilt setup requires root on Linux amd64.')
        import fcntl
        with open('/run/lock/frimps-slipstream-install.lock', 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            install(args)
        return 0
    except (ValueError, OSError, KeyError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        print('Slipstream optional setup: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
