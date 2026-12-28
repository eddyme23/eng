#!/usr/bin/env python3
"""Read-only VayDNS/DNSTT compatibility contract; does not install a native VayDNS server."""
import argparse,importlib.util,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parent

def contract(domain,public_key):
 domain=domain.lower().rstrip('.')
 if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',domain):raise ValueError('Invalid tunnel domain')
 if not re.fullmatch(r'[0-9a-fA-F]{64}',public_key) or int(public_key,16)==0:raise ValueError('Invalid DNSTT Noise public key')
 return {'schema':1,'type':'eng-vaydns-dnstt-compat','serverWire':'dnstt','dnsttCompatRequired':True,'recordType':'TXT','domain':domain,'publicKey':public_key.lower(),'sshBackend':'127.0.0.1:22','idleTimeoutSeconds':120,'keepaliveSeconds':10,'DNSHostExamples':{'udp':'vaydns+8.8.8.8','dot':'vaydns+tls://dns.google:853','doh':'vaydns+https://dns.google/dns-query'},'resolverTLSVerificationRequired':True,'serverListener':'authoritative DNS UDP53','scope':'Contract only; resolver/carrier DoT or DoH success is not proved by local UDP checks','repositoryReference':{'url':'https://github.com/eddyme23/vaydns','commit':'a0ff70110d5e96686ab8f4c8e1c44cd09be07a75','nativeDefaultWireCompatible':False},'cliWarning':'Mobile -dns adapter and upstream -udp/-dot CLI are different; do not exchange binaries blindly'}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--json',action='store_true');p.add_argument('--stream',action='store_true',help='Also verify the running DNSTT encrypted UDP stream; not a DoT or DoH client test');args=p.parse_args()
 spec=importlib.util.spec_from_file_location('audit',ROOT/'slowdns-audit-check.py');audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
 text=audit.command('systemctl','show','frimps-slowdns.service','-p','ExecStart','--value')
 endpoint,domain,backend=audit.running_config(text)
 if backend!='127.0.0.1:22':raise ValueError('Unexpected SSH backend; inspect before exporting')
 result=contract(domain,Path('/etc/slowdns/server.pub').read_text().strip());result['runningDNSListener']=endpoint
 if args.stream:audit.stream_check(domain)
 if args.json:print(json.dumps(result,indent=2))
 else:
  print('VayDNS compatibility: DNSTT wire, TXT, same domain/public key, SSH22; idle120s/keepalive10s.')
  print('UDP/DoT/DoH are client-to-recursive-resolver transports; no additional VPS resolver service required.')
  print('Native VayDNS defaults are incompatible; retain -dnstt-compat. Local UDP health does not prove carrier DoT or DoH.')
if __name__=='__main__':
 try:main()
 except (ValueError,OSError) as error:raise SystemExit('VayDNS contract: '+str(error))
