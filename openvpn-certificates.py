#!/usr/bin/env python3
"""Explicit ENG OpenVPN certificate provisioning; never auto-enables live services."""
import argparse
import datetime as dt
import fcntl
import hashlib
import importlib.util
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

ROOT=Path(__file__).resolve().parent
STATE=Path('/etc/frimps-v6')
REGISTRY=STATE/'openvpn-certificates.json'
MANAGED=STATE/'openvpn-certificate-service.json'
PKI=Path('/etc/openvpn/easy-rsa/pki')
EASYRSA=Path('/etc/openvpn/easy-rsa/easyrsa')
CLIENTS=Path('/etc/openvpn/certificate-clients')
HOOK=Path('/usr/local/libexec/frimps-v6-openvpn-policy.py')
CONFIGS={kind:Path('/etc/openvpn/server/frimps-'+kind+'.conf') for kind in ('udp','tcp')}
SOCKETS={kind:Path('/run/frimps-openvpn-'+kind+'.management') for kind in CONFIGS}
RUNTIME_MANAGER=Path('/usr/local/lib/frimps-v6/openvpn-certificates.py')
TIMER=Path('/etc/systemd/system/frimps-openvpn-certificates.timer')
SWEEP=Path('/etc/systemd/system/frimps-openvpn-certificates.service')
BACKUPS=Path('/var/backups/frimps-v6/openvpn-certificates')
CRL=Path('/etc/openvpn/eng-client.crl')


def run(*args,check=True,**kwargs):
    return subprocess.run(list(map(str,args)),check=check,capture_output=True,text=True,timeout=60,**kwargs)


def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def atomic(path,body,mode=0o600):
    path=Path(path)
    if path.is_symlink():raise ValueError('Refusing symlink: '+str(path))
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd,name=tempfile.mkstemp(dir=path.parent,prefix='.ovpn-cert-')
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,'wb') as out:out.write(body if isinstance(body,bytes) else body.encode())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)


def save(path,body):atomic(path,json.dumps(body,indent=2)+'\n')


def registry():
    data=json.loads(REGISTRY.read_text())
    if data.get('schema')!=1 or data.get('owner')!='eng-openvpn-certificates':raise ValueError('Unrecognized registry')
    return data


def x509_utc(record, field):
    try:
        return getattr(record, field + '_utc')
    except AttributeError:
        return getattr(record, field).replace(tzinfo=dt.timezone.utc)


def certificate_info(path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    c=x509.load_pem_x509_certificate(Path(path).read_bytes())
    if c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('Client leaf cannot be a CA')
    if ExtendedKeyUsageOID.CLIENT_AUTH not in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:raise ValueError('ClientAuth EKU required')
    if not c.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:raise ValueError('Digital signature required')
    names=c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(names)!=1:raise ValueError('Unique client CN required')
    return dict(commonName=names[0].value,serial=format(c.serial_number,'x'),
                fingerprint=c.fingerprint(hashes.SHA256()).hex(),
                notBefore=x509_utc(c, 'not_valid_before').isoformat(),
                notAfter=x509_utc(c, 'not_valid_after').isoformat())


def easyrsa(*args,days=None):
    env=dict(os.environ,EASYRSA_BATCH='1',EASYRSA_CRL_DAYS='30')
    if days is not None:env['EASYRSA_CERT_EXPIRE']=str(days)
    run(EASYRSA,*args,cwd=EASYRSA.parent,env=env)


def crl():
    easyrsa('gen-crl')
    run('openssl','crl','-in',PKI/'crl.pem','-noout','-verify','-CAfile',PKI/'ca.crt')
    atomic(CRL, (PKI/'crl.pem').read_bytes(),0o644)


def render(text,kind):
    expected={
        'verify-client-cert':'none','auth-user-pass-verify':'/usr/local/libexec/frimps-v6-openvpn-auth via-file',
        'username-as-common-name':'','duplicate-cn':''}
    for name,value in expected.items():
        rows=re.findall(r'^'+re.escape(name)+r'(?:[ \t]+([^\n]*))?$',text,re.M)
        if len(rows)!=1 or (rows[0] or '').strip()!=value:raise ValueError('Unrecognized password configuration: '+name)
    for name in ('auth-user-pass-optional','tls-verify','client-connect','client-disconnect','management','crl-verify','remote-cert-tls'):
        if re.search(r'^'+name+r'(?:\s|$)',text,re.M):raise ValueError('Existing custom hook/config requires review: '+name)
    hook=str(HOOK)+' --instance '+kind
    text=text.replace('verify-client-cert none','verify-client-cert optional')
    text=text.replace('auth-user-pass-verify /usr/local/libexec/frimps-v6-openvpn-auth via-file',
        'auth-user-pass-verify "'+hook+' auth" via-file')
    return text+'\nauth-user-pass-optional\nremote-cert-tls client\ncrl-verify '+str(CRL)+'\n'+\
        'tls-verify "'+hook+' tls"\nclient-connect "'+hook+' connect"\n'+\
        'client-disconnect "'+hook+' disconnect"\nmanagement '+str(SOCKETS[kind])+' unix\nmanagement-client-user root\n'


def enable():
    if MANAGED.exists():audit();return
    if not PKI.joinpath('ca.crt').is_file() or not EASYRSA.is_file():raise ValueError('Install existing ENG OpenVPN first')
    planned={kind:render(path.read_text(),kind) for kind,path in CONFIGS.items()}
    for path in SOCKETS.values():
        if path.exists():raise ValueError('Management socket already exists: '+str(path))
    if TIMER.exists() or SWEEP.exists():raise ValueError('Unmanaged certificate sweep exists')
    backup=BACKUPS/(time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+uuid.uuid4().hex[:8])
    backup.mkdir(parents=True,mode=0o700)
    for kind,path in CONFIGS.items():shutil.copy2(path,backup/(kind+'.conf'))
    if HOOK.exists():raise ValueError('Unmanaged auth hook exists; inspect before enable')
    if not REGISTRY.exists():save(REGISTRY,dict(schema=1,owner='eng-openvpn-certificates',certificates=[]))
    registry();crl()
    atomic(HOOK,(ROOT/'openvpn-auth-policy.py').read_bytes(),0o700)
    try:
        for kind,path in CONFIGS.items():atomic(path,planned[kind])
        run('systemctl','restart',*[f'frimps-openvpn-{k}.service' for k in CONFIGS])
        for kind in CONFIGS:run('systemctl','is-active','--quiet',f'frimps-openvpn-{kind}.service')
        record=dict(schema=1,owner='eng-openvpn-mixed-auth',backup=str(backup),backupHashes={k:sha(backup/(k+'.conf')) for k in CONFIGS},hookSHA256=sha(HOOK),configs={k:sha(p) for k,p in CONFIGS.items()})
        save(MANAGED,record);audit(timer=False)
        atomic(RUNTIME_MANAGER,Path(__file__).read_bytes(),0o700)
        atomic(SWEEP,'[Unit]\nDescription=ENG OpenVPN certificate expiry and CRL maintenance\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 '+str(RUNTIME_MANAGER)+' cleanup\n')
        atomic(TIMER,'[Unit]\nDescription=ENG OpenVPN certificate expiry sweep\n[Timer]\nOnBootSec=60s\nOnUnitActiveSec=60s\nAccuracySec=5s\n[Install]\nWantedBy=timers.target\n',0o644)
        os.chmod(SWEEP,0o644)
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now',TIMER.name)
        audit()
    except Exception:
        run('systemctl','disable','--now',TIMER.name,check=False)
        TIMER.unlink(missing_ok=True);SWEEP.unlink(missing_ok=True)
        run('systemctl','daemon-reload')
        MANAGED.unlink(missing_ok=True)
        for kind,path in CONFIGS.items():atomic(path,(backup/(kind+'.conf')).read_bytes())
        HOOK.unlink(missing_ok=True)
        run('systemctl','restart',*[f'frimps-openvpn-{k}.service' for k in CONFIGS])
        raise
    print('Mixed authentication enabled; password accounts preserved. Backup: '+str(backup))


def rollback():
    data=json.loads(MANAGED.read_text())
    if data.get('owner')!='eng-openvpn-mixed-auth':raise ValueError('Unknown managed service')
    backup=Path(data['backup']).resolve(strict=True)
    if BACKUPS.resolve() not in backup.parents:raise ValueError('Invalid backup path')
    for kind,path in CONFIGS.items():
        if sha(path)!=data['configs'][kind]:raise ValueError('Configuration changed; inspect before rollback')
        if sha(backup/(kind+'.conf'))!=data['backupHashes'][kind]:raise ValueError('Backup configuration checksum mismatch')
    run('systemctl','disable','--now',TIMER.name)
    for kind,path in CONFIGS.items():atomic(path,(backup/(kind+'.conf')).read_bytes())
    TIMER.unlink(missing_ok=True);SWEEP.unlink(missing_ok=True)
    run('systemctl','daemon-reload')
    run('systemctl','restart',*[f'frimps-openvpn-{k}.service' for k in CONFIGS])
    for kind in CONFIGS:run('systemctl','is-active','--quiet',f'frimps-openvpn-{kind}.service')
    MANAGED.unlink();HOOK.unlink(missing_ok=True)
    print('Previous password configurations restored; certificate registry/keys retained privately.')


def audit(timer=True):
    data=json.loads(MANAGED.read_text())
    if data.get('owner')!='eng-openvpn-mixed-auth' or data.get('schema')!=1:raise ValueError('Unrecognized service state')
    if sha(HOOK)!=data['hookSHA256']:raise ValueError('Authentication hook changed')
    for kind,path in CONFIGS.items():
        if sha(path)!=data['configs'][kind]:raise ValueError('Managed configuration changed: '+kind)
        run('systemctl','is-active','--quiet',f'frimps-openvpn-{kind}.service')
    if timer:
        run('systemctl','is-active','--quiet',TIMER.name)
        run('systemctl','is-enabled','--quiet',TIMER.name)
    registry()
    run('openssl','crl','-in',CRL,'-noout','-verify','-CAfile',PKI/'ca.crt')
    from cryptography import x509
    current_crl=x509.load_pem_x509_crl(CRL.read_bytes())
    if x509_utc(current_crl, 'next_update')<=dt.datetime.now(dt.timezone.utc):raise ValueError('Client CRL expired')
    print('Mixed-auth files/services verified; actual account login requires testing.')


def create(label,days):
    if not re.fullmatch('[a-zA-Z0-9_-]{1,32}',label) or not 1<=days<=3650:raise ValueError('Invalid label or validity days')
    data=registry()
    name='engcert-'+uuid.uuid4().hex
    easyrsa('build-client-full',name,'nopass',days=days)
    cert=PKI/'issued'/(name+'.crt');key=PKI/'private'/(name+'.key')
    record=certificate_info(cert)
    CLIENTS.mkdir(parents=True,exist_ok=True,mode=0o700)
    run('openssl','pkcs8','-topk8','-nocrypt','-in',key,'-out',CLIENTS/(name+'.key'))
    os.chmod(CLIENTS/(name+'.key'),0o600)
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    atomic(CLIENTS/(name+'.crt'),x509.load_pem_x509_certificate(cert.read_bytes()).public_bytes(serialization.Encoding.PEM))
    record.update(id=name,label=label,status='active')
    data['certificates'].append(record);save(REGISTRY,data)
    print('Certificate identity: '+name+'; expires '+record['notAfter'])
    print('UDP/TCP: 1194 | SSL Direct/Payload: 443, 8433')
    print('BShield WS: 80, 8080, 8880, 443 TLS path /openvpn')
    return name


def find(identity):
    data=registry();matches=[r for r in data['certificates'] if r['id']==identity]
    if len(matches)!=1:raise ValueError('Unknown certificate identity')
    return data,matches[0]


def export(identity):
    _,record=find(identity)
    if record['status']!='active' or dt.datetime.fromisoformat(record['notAfter'])<=dt.datetime.now(dt.timezone.utc):raise ValueError('Certificate inactive or expired')
    info=certificate_info(CLIENTS/(identity+'.crt'))
    if any(info[k]!=record[k] for k in info):raise ValueError('Certificate registry mismatch')
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    leaf=x509.load_pem_x509_certificate((CLIENTS/(identity+'.crt')).read_bytes())
    private=serialization.load_pem_private_key((CLIENTS/(identity+'.key')).read_bytes(),password=None)
    pub=lambda key:key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(leaf.public_key())!=pub(private.public_key()):raise ValueError('Client key/certificate mismatch')
    server=x509.load_pem_x509_certificate((PKI/'issued/server.crt').read_bytes())
    server_name=server.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    if not re.fullmatch('[A-Za-z0-9_.-]{1,253}',server_name):raise ValueError('Unsupported server certificate name')
    host=json.loads((STATE/'routes.json').read_text())['primaryDomain']
    if not re.fullmatch('[A-Za-z0-9.-]{1,253}',host):raise ValueError('Invalid endpoint')
    profile='client\ndev tun\nproto udp\nremote '+host+' 1194\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\nverify-x509-name '+server_name+' name\ndata-ciphers AES-256-GCM:AES-128-GCM\n'
    for tag,path in [('ca',PKI/'ca.crt'),('cert',CLIENTS/(identity+'.crt')),('key',CLIENTS/(identity+'.key')),('tls-crypt',Path('/etc/openvpn/tls-crypt.key'))]:
        profile+='<'+tag+'>\n'+path.read_text().strip()+'\n</'+tag+'>\n'
    print(json.dumps(dict(type='eng-openvpn-certificate-bundle',version=1,profile=profile,label=record['label'],expiresAt=record['notAfter']),indent=2))


def management(path,command):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(5);s.connect(str(path));s.sendall((command+'\n').encode())
        data=b''
        while len(data)<1048576:
            chunk=s.recv(65536)
            if not chunk:break
            data+=chunk
            text=data.decode(errors='replace')
            if command=='status 3' and '\nEND' in text:break
            if command!='status 3' and ('SUCCESS:' in text or 'ERROR:' in text):break
        else:raise ValueError('Oversized management response')
        return data.decode(errors='replace')


def disconnect(record):
    peers={}
    for path in (STATE/'openvpn-certificate-sessions').glob('*.json'):
        session=json.loads(path.read_text())
        if session.get('fingerprint')==record['fingerprint']:peers[(session.get('instance','udp'),session['peer'])]=session
    for kind,path in SOCKETS.items():
        status=management(path,'status 3')
        header=None
        for line in status.splitlines():
            fields=line.split('\t')
            if fields[:2]==['HEADER','CLIENT_LIST']:header=fields[2:]
            elif fields and fields[0]=='CLIENT_LIST':
                if header is None:raise ValueError('Missing management client header')
                row=dict(zip(header,fields[1:]))
                if (kind,row.get('Real Address')) in peers:
                    matched=peers[(kind,row['Real Address'])]
                    if matched.get('virtualAddress')!=row.get('Virtual Address'):continue
                    connected=int(row.get('Connected Since (time_t)','-1'))
                    recorded=int(dt.datetime.fromisoformat(matched['connectedAt']).timestamp())
                    if abs(recorded-connected)>5:raise ValueError('Session time mapping ambiguous; new authentication denied, inspect active removal')
                    cid=row.get('Client ID','')
                    if not cid.isdecimal():raise ValueError('Invalid client session ID')
                    response=management(path,'client-kill '+cid)
                    if 'SUCCESS:' not in response:raise ValueError('Active certificate disconnect failed')
                    deadline=time.monotonic()+10
                    while True:
                        current=management(path,'status 3')
                        present=any(l.startswith('CLIENT_LIST\t') and dict(zip(header,l.split('\t')[1:])).get('Client ID')==cid for l in current.splitlines())
                        if not present:break
                        if time.monotonic()>=deadline:raise ValueError('Certificate session removal timed out')
                        time.sleep(.1)


def revoke(identity):
    data,record=find(identity)
    record['status']='revoked';record['revocationPending']=True;save(REGISTRY,data)  # Deny new handshakes first.
    entries=[line.split('\t') for line in (PKI/'index.txt').read_text().splitlines()]
    revoked=any(len(row)>3 and row[0]=='R' and row[3].lower().lstrip('0')==record['serial'] for row in entries)
    if not revoked:easyrsa('revoke',identity)
    crl();disconnect(record)
    record['revocationPending']=False;save(REGISTRY,data)
    print('Certificate revoked and matching active sessions disconnected: '+identity)


def delete(identity):
    if not re.fullmatch(r'engcert-[0-9a-f]{32}',identity):raise ValueError('Invalid certificate identity')
    _,record=find(identity)
    files=[CLIENTS/(identity+'.key'),CLIENTS/(identity+'.crt'),PKI/'private'/(identity+'.key'),PKI/'reqs'/(identity+'.req')]
    sessions=[]
    for path in (STATE/'openvpn-certificate-sessions').glob('*.json'):
        if path.is_symlink():raise ValueError('Refusing symlink in session records')
        if json.loads(path.read_text()).get('fingerprint')==record['fingerprint']:sessions.append(path)
    for path in files:
        if path.is_symlink() or (path.exists() and not path.is_file()):raise ValueError('Unexpected certificate file: '+str(path))
    # Any CRL/active-disconnect failure leaves the revoked entry and all files
    # available for inspection/retry. Never delete first or kill by shared CN.
    revoke(identity)
    # EasyRSA moves revoked private material into serial-named archives.
    # Remove only this serial's archived key/request, retaining its public cert.
    for directory,suffix in (('private_by_serial','.key'),('reqs_by_serial','.req')):
        for path in (PKI/'revoked'/directory).glob('*'+suffix):
            if path.stem.lower().lstrip('0')==record['serial'].lower().lstrip('0'):
                if path.is_symlink() or not path.is_file():raise ValueError('Unexpected revoked private file')
                files.append(path)
    for path in files+sessions:path.unlink(missing_ok=True)
    data,_=find(identity)
    data['certificates']=[r for r in data['certificates'] if r['id']!=identity]
    save(REGISTRY,data)
    # Keep the PKI index, revoked public certificate and CRL: deleting the
    # revocation history would permit unsafe serial reuse or lose audit state.
    print('Certificate account deleted after revocation and session removal: '+identity)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    for action in ('enable','audit','list','cleanup','rollback'):sub.add_parser(action)
    create_parser=sub.add_parser('create');create_parser.add_argument('label');create_parser.add_argument('days',type=int)
    for action in ('export','revoke','delete'):sub.add_parser(action).add_argument('identity')
    renew_parser=sub.add_parser('renew');renew_parser.add_argument('identity');renew_parser.add_argument('days',type=int)
    args=parser.parse_args()
    if sys.platform!='linux' or os.geteuid()!=0:raise ValueError('Run as root on Linux')
    os.umask(0o077);STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with open(STATE/'.openvpn-accounts.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args.action in ('create','renew','export','revoke','delete','cleanup') and not MANAGED.exists():raise ValueError('Enable managed certificate support first')
        if args.action=='enable':enable()
        elif args.action=='rollback':rollback()
        elif args.action=='audit':audit()
        elif args.action=='create':create(args.label,args.days)
        elif args.action=='renew':
            _,old=find(args.identity)
            replacement=create(old['label'],args.days)
            revoke(args.identity)
            print('Renewal replacement identity: '+replacement)
        elif args.action=='export':export(args.identity)
        elif args.action=='revoke':revoke(args.identity)
        elif args.action=='delete':delete(args.identity)
        elif args.action=='cleanup':
            for record in registry()['certificates']:
                if record.get('revocationPending') or (record['status']=='active' and dt.datetime.fromisoformat(record['notAfter'])<=dt.datetime.now(dt.timezone.utc)):revoke(record['id'])
            from cryptography import x509
            path=CRL
            current=x509.load_pem_x509_crl(path.read_bytes()) if path.exists() else None
            if current is None or x509_utc(current, 'next_update')<dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=7):crl()
        else:
            for r in registry()['certificates']:print(r['id'],r['label'],r['status'],r['notAfter'])


if __name__=='__main__':
    try:main()
    except Exception as error:raise SystemExit('OpenVPN certificates: '+str(error))
