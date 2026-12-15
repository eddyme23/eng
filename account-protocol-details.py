#!/usr/bin/env python3
"""Read-only, shared DNS/Slipstream/BHTTP details for SSH account summaries."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import ssl
import subprocess

def load(path):
    if not path.exists():return {}
    try:return json.loads(path.read_text())
    except (ValueError,OSError):return {}

def ports(path):
    if not path.exists():return []
    values={}
    for line in path.read_text().splitlines():
        match=re.fullmatch(r'(BHTTP_PORTS|BHTTP_PORT)=(.*)',line)
        if match:
            try:values[match[1]]=' '.join(shlex.split(match[2]))
            except ValueError:pass
    text=values.get('BHTTP_PORTS',values.get('BHTTP_PORT',''))
    if not re.fullmatch(r'[0-9 ]+',text):return []
    result=list(dict.fromkeys(int(p) for p in text.split()))
    return result if result and all(1<=p<=65535 for p in result) else []

def status(*units):
    states=[]
    for unit in units:
        try:
            result=subprocess.run(['systemctl','is-active',unit],text=True,capture_output=True,timeout=5)
            states.append(result.stdout.strip())
        except (OSError,subprocess.TimeoutExpired):return 'Unknown'
    if all(s=='active' for s in states):return 'Active'
    if 'failed' in states:return 'Failed'
    if any(s=='active' for s in states):return 'Partly active'
    return 'Stopped' if all(s=='inactive' for s in states) else 'Unavailable'

def slipstream_certificate(record):
    candidate=Path(record.get('candidate',''))
    if not candidate.is_absolute():raise ValueError('Slipstream certificate location is not configured')
    raw=(candidate/'server.pem').read_bytes()
    if len(raw)>65536:raise ValueError('Unexpected Slipstream certificate size')
    config=load(candidate/'config.json')
    if hashlib.sha256(raw).hexdigest()!=config.get('certificateSHA256'):
        raise ValueError('Slipstream certificate does not match its configured fingerprint')
    text=raw.decode('ascii').strip()
    if not re.fullmatch(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+\s+-----END CERTIFICATE-----',text):
        raise ValueError('Expected only the public Slipstream certificate PEM')
    ssl.PEM_cert_to_DER_cert(text)
    return text

def details(state,ip,ns,key,auth):
    state=Path(state)
    configured_ports=ports(state/'bhttp.env')
    if configured_ports:
        endpoint=ip+':'+', '.join(map(str,configured_ports))
        record=load(state/'bhttp2-state.json')
        if record.get('phase')=='active':
            print('  BHTTP v1   : '+endpoint+' ['+status('frimps-bhttp.service','frimps-bhttp-mux.service')+']')
            print('  BHTTP v2   : '+endpoint+' ['+status('frimps-bhttp2.service','frimps-bhttp-mux.service')+']')
            print('  BHTTP auth : Same SSH account; select v1 or v2 in the app')
        else:
            print('  BHTTP v1   : '+endpoint+' ['+status('frimps-bhttp.service')+']')
            print('  BHTTP v2   : '+('Setup incomplete; inspect bhttp2-manage.sh audit' if record else 'Not installed'))
    print('  SlowDNS/DNSTT: '+ip+':53 (UDP)')
    print('  Tunnel NS  : '+ns)
    public=Path(key).read_text().strip() if Path(key).is_file() else ''
    print('  DNS PUB KEY: '+(public if re.fullmatch(r'[0-9a-fA-F]{64}',public) else 'Not configured'))
    print('  VayDNS     : Same tunnel NS and DNS public key; DNSTT-compatible UDP/DoT client; TXT records')
    print('  DNS tweak  : UDP 8.8.8.8; VayDNS UDP vaydns+8.8.8.8')
    print('  DNS DoT    : VayDNS vaydns+tls://dns.google:853 (carrier resolver)')
    print('  VayDNS mode: DNSTT compatibility required; preserve idle120s / keepalive10s')
    slip=load(state/'dns-dispatch-state.json')
    if slip.get('phase')=='active' and slip.get('slipDomain'):
        print('  Slipstream : '+ip+':53 (UDP) ['+status('frimps-slipstream.service','frimps-dns-dispatch.service')+']')
        print('  Slipstream NS: '+str(slip['slipDomain']))
        print('  Slipstream auth: '+('Same SSH certificate bundle' if auth=='certificate' else 'Same SSH username and password'))
        print('  Slipstream tweak: recursive resolver 8.8.8.8:53; or authoritative '+ip+':53')
        try:
            certificate=slipstream_certificate(slip)
        except (ValueError,OSError,UnicodeError):
            print('  Slipstream certificate: unavailable or fingerprint mismatch; run bash ./dns-dispatch.sh audit')
        else:
            print('\n  Slipstream server certificate for Gen (public PEM):')
            print(certificate)
            print('  Copy the complete BEGIN/END CERTIFICATE block into Gen.\n')
    else:print('  Slipstream : '+('Setup incomplete; inspect dns-dispatch.sh audit' if slip else 'Not configured'))
    print('  Endpoints show configuration/service state; client browsing still requires verification.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state-dir',required=True);p.add_argument('--ip',required=True)
    p.add_argument('--ns',required=True);p.add_argument('--key',default='/etc/slowdns/server.pub')
    p.add_argument('--auth',choices=['password','certificate'],required=True)
    a=p.parse_args();details(a.state_dir,a.ip,a.ns,a.key,a.auth)

if __name__=='__main__':main()
