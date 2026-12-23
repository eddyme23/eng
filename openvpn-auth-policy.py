#!/usr/bin/env python3
"""ENG mixed-auth hook. Certificate metadata is trusted ONLY from OpenVPN.

Do not expose this program as a network service. OpenVPN verifies the chain,
client EKU, validity and CRL before these hooks; the registry is an additional
authorization boundary. No certificate can override bad supplied credentials.
"""
import argparse
import ctypes
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile


def load(path):
    return json.loads(Path(path).read_text())


def identity(env):
    fingerprint=env.get('tls_digest_sha256_0','').replace(':','').lower()
    serial=env.get('tls_serial_hex_0','').replace(':','').lower().lstrip('0') or '0'
    cn=env.get('X509_0_CN','')
    if not re.fullmatch('[0-9a-f]{64}',fingerprint):raise ValueError('No verified leaf identity')
    if not re.fullmatch('[0-9a-f]{1,40}',serial):raise ValueError('Invalid leaf serial')
    return fingerprint,serial,cn


def certificate(state,env,now=None):
    fingerprint,serial,cn=identity(env)
    registry=load(Path(state)/'openvpn-certificates.json')
    if registry.get('schema')!=1 or registry.get('owner')!='eng-openvpn-certificates':
        raise ValueError('Unknown certificate registry')
    records=[r for r in registry['certificates'] if r.get('fingerprint')==fingerprint]
    if len(records)!=1:raise ValueError('Unknown or ambiguous certificate')
    record=records[0]
    now=now or dt.datetime.now(dt.timezone.utc)
    if record.get('serial')!=serial or record.get('commonName')!=cn or record.get('status')!='active':
        raise ValueError('Certificate is not authorized')
    before=dt.datetime.fromisoformat(record['notBefore'])
    after=dt.datetime.fromisoformat(record['notAfter'])
    if before.tzinfo is None or after.tzinfo is None or not before<=now<after:
        raise ValueError('Certificate authorization expired or not yet valid')
    return record


def password_matches(password, expected):
    # Debian and Ubuntu provide libcrypt.so.1 independently of Python's
    # removed crypt module. Each OpenVPN hook runs in its own process.
    if (not isinstance(expected, str) or not expected or expected.startswith(('!', '*'))
            or '\0' in password or '\0' in expected):
        return False
    crypt = ctypes.CDLL('libcrypt.so.1').crypt
    crypt.argtypes = (ctypes.c_char_p, ctypes.c_char_p)
    crypt.restype = ctypes.c_char_p
    encoded = expected.encode('ascii')
    actual = crypt(password.encode('utf-8'), encoded)
    return actual is not None and hmac.compare_digest(actual, encoded)


def authenticate(state,credential_file,env,now=None,password_only=False):
    # OpenVPN via-file emits empty lines when auth-user-pass was omitted.
    raw=Path(credential_file).read_text()
    if len(raw)>16384:raise ValueError('Oversized credentials')
    values=raw.splitlines()
    username,password=(values+['',''])[:2]
    if username or password:
        # Preserve the existing password store/expiry semantics. If a cert was
        # presented, it must also be a registered client certificate.
        if env.get('tls_digest_sha256_0'):certificate(state,env,now)
        users=load(Path(state)/'openvpn-users.json')
        user=next((u for u in users if u['name']==username),None)
        if now is None:
            now = dt.datetime.now() if password_only else dt.datetime.now(dt.timezone.utc)
        today = now.date().isoformat()
        if not user or user['expiresAt']<today:return False
        return password_matches(password,user['passwordHash'])
    if password_only:
        return False
    certificate(state,env,now)
    return True


def session_path(state,env):
    proto=env.get('_eng_instance','udp')
    address=str(ipaddress.IPv4Address(env['trusted_ip']))
    port=int(env['trusted_port'])
    if not 1<=port<=65535:raise ValueError('Invalid session port')
    tag=hashlib.sha256((proto+'|'+address+':'+str(port)).encode()).hexdigest()
    return Path(state)/'openvpn-certificate-sessions'/(tag+'.json'),address+':'+str(port)


def connected(state,env):
    # Only certificate-bearing sessions are recorded; no passwords or keys.
    path,peer=session_path(state,env)
    if not env.get('tls_digest_sha256_0'):
        # Clear stale cert ownership if this backend tuple is reused by password auth.
        path.unlink(missing_ok=True)
        return
    record=certificate(state,env)
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    body=dict(fingerprint=record['fingerprint'],serial=record['serial'],peer=peer,
              connectedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
              virtualAddress=env.get('ifconfig_pool_remote_ip',''),instance=env.get('_eng_instance','udp'))
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.session-')
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w') as out:json.dump(body,out)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir',default='/etc/frimps-v6')
    parser.add_argument('--instance',choices=['udp','tcp'],default='udp')
    parser.add_argument('action',choices=['auth','password-only','tls','connect','disconnect'])
    parser.add_argument('arguments',nargs='*')
    args=parser.parse_args();env=dict(os.environ,_eng_instance=args.instance)
    if args.action in ('auth', 'password-only'):
        password_only = args.action == 'password-only'
        if len(args.arguments)!=1 or not authenticate(
                args.state_dir,args.arguments[0],{} if password_only else env,password_only=password_only):
            return 1
    elif args.action=='tls':
        if not args.arguments:raise ValueError('Missing certificate depth')
        if int(args.arguments[0])==0:certificate(args.state_dir,env)
    elif args.action=='connect':connected(args.state_dir,env)
    else:
        path,_=session_path(args.state_dir,env)
        # Avoid deleting a newer session that reused a UDP tuple.
        if path.exists() and env.get('tls_digest_sha256_0'):
            fingerprint,_,_=identity(env)
            if load(path).get('fingerprint')==fingerprint:path.unlink()
    return 0


if __name__=='__main__':
    try:sys.exit(main())
    except Exception:sys.exit(1)  # Fail closed; never print credentials/material.
