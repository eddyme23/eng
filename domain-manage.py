#!/usr/bin/env python3
"""Transactional hostname migration for the installed ENG configuration."""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time

ROOT = Path('/')
STATE = '/etc/frimps-v6/'
UNITS = '/etc/systemd/system/'
BACKUPS = '/var/backups/frimps-v6/domains'
SCRIPTS = Path(__file__).resolve().parent


def path(name):
    return ROOT / name.lstrip('/')


def run(*args):
    return subprocess.run(args, check=True, text=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()


def hostname(value):
    value = value.lower().rstrip('.')
    if len(value) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in value.split('.')) or '.' not in value:
        raise ValueError('Invalid DNS hostname')
    return value


def read_json(name):
    return json.loads(path(name).read_text())


def env(name):
    values = {}
    for line in path(name).read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if sep:
            values[key] = ' '.join(shlex.split(value))
    return values


def digest(data):
    return hashlib.sha256(data).hexdigest()


def atomic(name, data, mode=None, uid=None, gid=None):
    target = path(name)
    info = target.stat() if target.exists() else None
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix='.domain-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), mode if mode is not None else info.st_mode & 0o777)
            os.fchown(f.fileno(), uid if uid is not None else info.st_uid, gid if gid is not None else info.st_gid)
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def certificate(cert, key, host):
    run('openssl', 'x509', '-in', str(path(cert)), '-checkend', '0', '-noout')
    # checkhost output is used because some OpenSSL releases exit zero on mismatch.
    if 'does match certificate' not in run('openssl', 'x509', '-in', str(path(cert)), '-noout', '-checkhost', host):
        raise ValueError('Certificate does not cover ' + host)
    if run('openssl', 'x509', '-in', str(path(cert)), '-pubkey', '-noout') != run('openssl', 'pkey', '-in', str(path(key)), '-pubout'):
        raise ValueError('Certificate and private key do not match')


def tls_trust_file(cert):
    leaf = str(path(cert))
    subject = run('openssl', 'x509', '-in', leaf, '-noout', '-subject', '-nameopt', 'RFC2253')
    issuer = run('openssl', 'x509', '-in', leaf, '-noout', '-issuer', '-nameopt', 'RFC2253')
    if subject.partition('=')[2] == issuer.partition('=')[2]:
        # Only trust a locally selected self-signed certificate after verifying its own signature.
        run('openssl', 'verify', '-check_ss_sig', '-CAfile', leaf, leaf)
        return leaf
    # An issued fullchain is not a CA trust store. In particular, a cross-signed
    # intermediate may still require a different root from the system bundle.
    return str(path('/etc/ssl/certs/ca-certificates.crt'))


def verify_tls_listener(cert, host, address='127.0.0.1:443'):
    trust = tls_trust_file(cert)
    try:
        run('timeout', '15', 'openssl', 's_client', '-connect', address, '-servername', host,
            '-verify_hostname', host, '-verify_return_error', '-CAfile', trust, '-brief')
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or '').strip()
        raise ValueError('TLS verification failed for '+host+': '+detail) from error


def prepare_certificate(args, host):
    if args.cert and args.key:
        cert, key = args.cert, args.key
    elif args.self_signed:
        directory = STATE + 'self-signed/' + host
        path(directory).mkdir(mode=0o700, parents=True, exist_ok=True)
        cert, key = directory + '/fullchain.pem', directory + '/privkey.pem'
        if not path(cert).exists() and not path(key).exists():
            run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '365', '-subj', '/CN='+host,
                '-addext', 'subjectAltName=DNS:'+host, '-keyout', str(path(key)), '-out', str(path(cert)))
    elif args.cloudflare_credentials:
        cert, key = '/etc/letsencrypt/live/'+host+'/fullchain.pem', '/etc/letsencrypt/live/'+host+'/privkey.pem'
        if not path(cert).exists():
            run('certbot', 'certonly', '--non-interactive', '--agree-tos', '--email', 'edddxxxemma@gmail.com',
                '--dns-cloudflare', '--dns-cloudflare-credentials', args.cloudflare_credentials,
                '--dns-cloudflare-propagation-seconds', '60', '--cert-name', host, '-d', host)
    else:
        raise ValueError('Choose --cert and --key, --self-signed or --cloudflare-credentials')
    for value in (cert, key):
        if not re.fullmatch(r'/[-A-Za-z0-9._/]+', value):
            raise ValueError('Use simple absolute certificate paths')
    certificate(cert, key, host)
    return cert, key


def delegated_nameservers(domain):
    # A recursive resolver follows the delegation to the tunnel listener. That
    # listener may handle TXT tunnel queries without answering apex NS queries.
    # Discover the closest enclosing parent zone and ask its authority directly.
    parent = domain.partition('.')[2]
    while parent:
        authorities = run('dig', '+time=2', '+tries=1', '+short', 'NS', parent).splitlines()
        if authorities:
            names = set()
            for authority in authorities:
                try:
                    authority = hostname(authority)
                    reply = run('dig', '+time=2', '+tries=1', '@'+authority, domain, 'NS',
                                '+norecurse', '+noall', '+answer', '+authority')
                except (ValueError, subprocess.CalledProcessError):
                    continue
                for line in reply.splitlines():
                    fields = line.split()
                    if (len(fields) == 5 and fields[0].rstrip('.').lower() == domain
                            and fields[2:4] == ['IN', 'NS']):
                        try:
                            names.add(hostname(fields[4]))
                        except ValueError:
                            continue
            return sorted(names)
        parent = parent.partition('.')[2]
    return []


def dns_check(domain, address, delegated=False):
    names = delegated_nameservers(domain) if delegated else [domain]
    if not names or not any(address in run('dig', '+short', 'A', n).splitlines() for n in names):
        raise ValueError('DNS does not resolve/delegate to the supplied VPS IPv4: '+domain)


def build_plan(args):
    routes = read_json(STATE+'routes.json')
    runtime = env(STATE+'runtime.env')
    opts = env(STATE+'service-options.env')
    changes = {}
    units = set()

    def put(name, data, unit=None):
        if isinstance(data, str):
            data = data.encode()
        if data != path(name).read_bytes():
            changes[name] = data
            if unit:
                units.add(unit)

    def obj(name):
        return json.loads(changes.get(name, path(name).read_bytes()))

    def write_json(name, value, unit=None):
        put(name, json.dumps(value, indent=2)+'\n', unit)

    def replace(name, pairs, unit=None, required=False):
        if not path(name).is_file():
            if required:
                raise ValueError('Missing managed configuration: '+name)
            return
        data = changes.get(name, path(name).read_bytes()).decode()
        # Match complete hostname/path tokens, never substrings of another host.
        for old, new in pairs:
            if old != new:
                data = re.sub(r'(?<![A-Za-z0-9_.-])'+re.escape(old)+r'(?![A-Za-z0-9_.-])', lambda _: new, data)
        put(name, data, unit)

    old = routes['primaryDomain']
    new = hostname(args.primary) if args.primary else old
    if args.primary or args.cert or args.self_signed or args.cloudflare_credentials:
        if args.primary:
            dns_check(new, args.ip)
        cert, key = prepare_certificate(args, new)
        old_cert, old_key = runtime['V6_STORED_CERT_FILE'], runtime['V6_STORED_KEY_FILE']
        pairs = [(old_cert, cert), (old_key, key), (old, new)]
        routes['primaryDomain'] = new
        write_json(STATE+'routes.json', routes)
        for name, unit in [(STATE+'runtime.env', None),(STATE+'tlsmux.service',None),
            (STATE+'nginx-main-tls.conf',None),('/etc/nginx/conf.d/frimps-v6-main.conf','nginx.service'),
            (UNITS+'frimps-v6-tlsmux.service','frimps-v6-tlsmux.service'),
            ('/etc/hysteria1/config.json','hysteria1-server.service'),('/etc/hysteria2/config.yaml','hysteria2-server.service'),
            ('/etc/zivpn/config.json','zivpn.service'),('/etc/openvpn/frimps-stunnel.conf','frimps-openvpn-stunnel.service'),
            ('/etc/openvpn/client-template.ovpn',None),(UNITS+'frimps-hcr-tls.service','frimps-hcr-tls.service'),
            (UNITS+'frimps-panel.service','frimps-panel.service')]:
            replace(name, pairs if name.endswith(('runtime.env', 'tlsmux.service', 'nginx-main-tls.conf', 'frimps-v6-main.conf', 'client-template.ovpn')) else pairs[:2], unit)
        for item in path(UNITS+'frimps-v6-tlsmux.service.d').glob('*.conf'):
            replace('/'+str(item.relative_to(ROOT)), pairs, 'frimps-v6-tlsmux.service')
        for item in path('/etc/openvpn/clients').glob('*.ovpn'):
            name='/'+str(item.relative_to(ROOT))
            content=re.sub(r'(?m)^(remote\s+)'+re.escape(old)+r'(?=\s|$)',lambda match:match[1]+new,item.read_text())
            put(name,content)
        for item in path('/etc/wireguard/clients').glob('*.conf'):
            name='/'+str(item.relative_to(ROOT))
            content=re.sub(r'(?m)^(Endpoint\s*=\s*)'+re.escape(old)+r'(?=:)',lambda match:match[1]+new,item.read_text())
            put(name,content)
        for item in path('/etc/hysteria2/clients').glob('*.uri'):
            name='/'+str(item.relative_to(ROOT))
            content=re.sub(r'(@|[?&]sni=)'+re.escape(old)+r'(?=[:&#\s]|$)',lambda match:match[1]+new,item.read_text())
            put(name,content)
        panel = '/etc/frimps-panel/web.json'
        if path(panel).exists():
            data = obj(panel)
            if data.get('domain') == old:
                data['domain'] = new
                data['origin'] = f'https://{new}:{data["port"]}'
                write_json(panel, data, 'frimps-panel.service')
    dispatch_name = STATE+'dns-dispatch-state.json'
    dispatch = obj(dispatch_name) if path(dispatch_name).exists() else None
    master_name = STATE+'masterdns.json'
    master = obj(master_name) if path(master_name).exists() else None
    config_name = '/etc/frimps-dns-dispatch/config.json'
    config = obj(config_name) if dispatch else None
    zones = {'slow': dispatch['slowDomain'] if dispatch else opts.get('V6_SLOWDNS_NS'),
             'slip': dispatch['slipDomain'] if dispatch else None,
             'master': master['domain'] if master else None}
    for kind in zones:
        value = getattr(args,kind)
        if not value:
            continue
        if not zones[kind]:
            raise ValueError(kind+' transport is not installed')
        value = hostname(value)
        dns_check(value,args.ip,True)
        previous = zones[kind]
        if value == previous:
            continue
        if any(other and (value == other or value.endswith('.'+other) or other.endswith('.'+value)) for k,other in zones.items() if k != kind):
            raise ValueError('Tunnel domains must be separate and non-overlapping')
        zones[kind] = value
        option = {'slow':'V6_SLOWDNS_NS','slip':'V6_SLIPSTREAM_DOMAIN','master':'V6_MASTERDNS_DOMAIN'}[kind]
        name = STATE+'service-options.env'
        content = changes.get(name,path(name).read_bytes()).decode()
        content = re.sub(r'^'+option+r'=.*$',option+'='+value,content,flags=re.M) if re.search(r'^'+option+r'=',content,re.M) else content+'\n'+option+'='+value+'\n'
        put(name,content)
        if kind == 'slow':
            replace(UNITS+'frimps-slowdns.service',[(previous,value)],'frimps-slowdns.service',True)
            if dispatch:
                replace(UNITS+'frimps-slowdns.service.d/50-dns-dispatch.conf',[(previous,value)],'frimps-slowdns.service',True)
                dispatch['slowDomain'] = value
        elif kind == 'slip':
            replace(UNITS+'frimps-slipstream.service',[(previous,value)],'frimps-slipstream.service',True)
            candidate = dispatch['candidate']+'/config.json'
            data = obj(candidate); data['domain'] = value; write_json(candidate,data)
            dispatch['slipDomain'] = value
        else:
            replace(STATE+'masterdns.toml',[(previous,value)],'frimps-masterdns.service',True)
            master['domain'] = value
        if dispatch:
            for route in config['routes']:
                if route['domain'] == previous:
                    route['domain'] = value
            write_json(config_name,config,'frimps-dns-dispatch.service')
    # Audit manifests must be updated only for files in this transaction.
    if dispatch and any(getattr(args, kind) for kind in zones):
        for group in ('protected','installed'):
            for name in dispatch[group]:
                if name in changes:
                    dispatch[group][name] = digest(changes[name])
        write_json(dispatch_name,dispatch)
    if master and args.master:
        for name in master['installed']:
            if name in changes:
                master['installed'][name] = digest(changes[name])
        write_json(master_name,master)
    return changes, units


def restart(units):
    run('systemctl','daemon-reload')
    for unit in sorted(units, key=lambda u: (u == 'frimps-dns-dispatch.service',u)):
        run('systemctl','restart',unit)
        run('systemctl','is-active','--quiet',unit)


def audit():
    runtime = env(STATE+'runtime.env')
    certificate(runtime['V6_STORED_CERT_FILE'], runtime['V6_STORED_KEY_FILE'], read_json(STATE+'routes.json')['primaryDomain'])
    run('bash',str(SCRIPTS/'protocol-health-v6.sh'),'--live')
    host=read_json(STATE+'routes.json')['primaryDomain']
    verify_tls_listener(runtime['V6_STORED_CERT_FILE'], host)
    if not path(STATE+'dns-dispatch-state.json').exists():
        run('python3',str(SCRIPTS/'slowdns-audit-check.py'),'stream','--domain',env(STATE+'service-options.env')['V6_SLOWDNS_NS'])


def ensure_renewal():
    cert=env(STATE+'runtime.env')['V6_STORED_CERT_FILE']
    if cert.startswith('/etc/letsencrypt/live/'):
        run('systemctl','enable','--now','certbot.timer')


def apply(changes, units):
    if not changes:
        print('No configuration changes required.'); return
    backup = path(BACKUPS)/time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
    backup.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    backup = Path(tempfile.mkdtemp(prefix=backup.name+'-', dir=backup.parent))
    manifest = {'units':sorted(units),'files':{}}
    for i,(name,data) in enumerate(changes.items()):
        info=path(name).stat(); original=path(name).read_bytes(); file=str(i)
        (backup/file).write_bytes(original)
        manifest['files'][name]={'file':file,'mode':info.st_mode & 0o777,'uid':info.st_uid,'gid':info.st_gid,'before':digest(original),'after':digest(data)}
    (backup/'transaction.json').write_text(json.dumps(manifest,indent=2))
    print('Backup: '+str(backup),flush=True)
    try:
        for name,data in changes.items():
            atomic(name,data)
        restart(units); audit(); ensure_renewal()
    except BaseException:
        restore(backup,internal=True)
        raise
    print('Migration completed; regenerate affected client profiles.')


def restore(backup, internal=False):
    backup=Path(backup).resolve()
    if path(BACKUPS).resolve() not in backup.parents:
        raise ValueError('Use a managed domain migration backup')
    saved=json.loads((backup/'transaction.json').read_text())
    for name,info in saved['files'].items():
        current=digest(path(name).read_bytes())
        if current not in (info['before'],info['after']):
            raise ValueError('Configuration changed since migration: '+name)
        if digest((backup/info['file']).read_bytes()) != info['before']:
            raise ValueError('Backup checksum mismatch: '+name)
    for name,info in saved['files'].items():
        atomic(name,(backup/info['file']).read_bytes(),info['mode'],info['uid'],info['gid'])
    restart(saved['units']); audit()
    print('Restored '+str(backup))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['apply','audit','rollback'])
    parser.add_argument('--primary'); parser.add_argument('--slow'); parser.add_argument('--slip'); parser.add_argument('--master')
    parser.add_argument('--ip'); parser.add_argument('--cert'); parser.add_argument('--key'); parser.add_argument('--self-signed',action='store_true'); parser.add_argument('--cloudflare-credentials'); parser.add_argument('--backup')
    args=parser.parse_args()
    if os.geteuid()!=0: parser.error('Run as root')
    os.umask(0o077)
    if args.ip: args.ip=str(ipaddress.IPv4Address(args.ip))
    if any((args.primary,args.slow,args.slip,args.master)) and not args.ip: parser.error('--ip is required for domain changes')
    with path(STATE+'domain-migration.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.action=='audit':
            audit()
            options=env(STATE+'service-options.env')
            for key in ('V6_SLOWDNS_NS','V6_SLIPSTREAM_DOMAIN','V6_MASTERDNS_DOMAIN'):
                if options.get(key): print(key+'='+options[key])
            print('Domain/service audit passed')
        elif args.action=='rollback': restore(args.backup)
        else:
            audit()
            changes,units=build_plan(args)
            apply(changes,units)


if __name__=='__main__':
    try: main()
    except (ValueError,OSError,subprocess.CalledProcessError) as error:
        raise SystemExit('Domain migration failed: '+str(error))
