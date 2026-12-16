#!/usr/bin/env python3
"""Explicit ENG start/stop controls with persistent operator-stop intent."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

UNIT_DIR=Path('/etc/systemd/system')
GROUPS={
 'bhttp':('BHTTP v1/v2 shared frontend','frimps-bhttp.service frimps-bhttp2.service frimps-bhttp-mux.service'),
 'bhttp1':('BHTTP v1 backend','frimps-bhttp.service'),
 'bhttp2':('BHTTP v2 backend only','frimps-bhttp2.service'),
 'slipstream':('Slipstream backend','frimps-slipstream.service'),
 'hysteria1':('Hysteria 1','hysteria1-server.service'),
 'zivpn':('ZiVPN','zivpn.service'),
 'udpcustom':('UDP Custom','frimps-udp-custom.service'),
 'fastdns':('FAST DNS','frimps-fastdns.service'),
 'udpx':('UDPx','frimps-udpx.service'),
 'masterdns':('MasterDNS','frimps-masterdns.service'),
 'icmp':('ICMP + SSH experimental','frimps-icmp.service'),
}

def run(*args,check=True):return subprocess.run(list(args),check=check,capture_output=True,text=True)

def group_units(group,state):
    if group=='bhttp' and not (Path(state)/'bhttp2-state.json').exists():
        return ['frimps-bhttp.service','frimps-bhttp-alt.socket']
    return GROUPS[group][1].split()

def summary(group,state):
    units=group_units(group,state)
    installed=[u for u in units if run('systemctl','cat',u,check=False).returncode==0]
    if not installed:return 'Not installed'
    states=[run('systemctl','is-active',u,check=False).stdout.strip() for u in installed]
    active=sum(s=='active' for s in states)
    if active==len(units):return 'Active'
    if active:return 'Partly active'
    if 'failed' in states:return 'Failed'
    if 'activating' in states:return 'Starting'
    if 'deactivating' in states:return 'Stopping'
    if all(s in ('inactive','failed') for s in states):
        stopped=any((Path(state)/'stopped-services'/u).exists() for u in installed)
        return 'Stopped by you' if stopped else 'Stopped'
    return 'Unknown'

def menu_status(state):
    choices=[('hysteria1','Hysteria 1'),('slipstream','Slipstream'),('zivpn','ZiVPN'),
             ('udpcustom','UDP Custom'),('bhttp1','BHTTP v1 only'),('bhttp2','BHTTP v2 only'),
             ('bhttp','BHTTP v1/v2 and shared frontend'),('fastdns','FAST DNS'),('udpx','UDPx'),('masterdns','MasterDNS'),('icmp','ICMP + SSH experimental')]
    for number,(group,label) in enumerate(choices,1):
        print(str(number)+'\t'+label+'\t'+summary(group,state))

def control(action,group,state):
    if group not in GROUPS:raise ValueError('Unknown managed protocol')
    state=Path(state).resolve()
    if not re.fullmatch(r'/[A-Za-z0-9_./-]+',state.as_posix()):raise ValueError('State path must be an absolute Linux path without whitespace')
    units=GROUPS[group][1].split()
    if group=='bhttp' and not (state/'bhttp2-state.json').exists():
        units=['frimps-bhttp.service','frimps-bhttp-alt.socket','frimps-bhttp-alt.service']
    units=[u for u in units if run('systemctl','cat',u,check=False).returncode==0]
    if not units:raise ValueError('This protocol is not installed')
    stopped=state/'stopped-services'
    if action=='status':
        for unit in units:
            active=run('systemctl','is-active',unit,check=False).stdout.strip()
            print(unit+': '+active+(' (stopped by operator)' if (stopped/unit).exists() else ''))
        return
    stopped.mkdir(parents=True,exist_ok=True,mode=0o755)
    for unit in units:
        marker=stopped/unit
        dropin=UNIT_DIR/(unit+'.d')/'95-eng-operator-stop.conf'
        text='# ENG-OPERATOR-STOP\n[Unit]\nConditionPathExists=!'+marker.as_posix()+'\n'
        if dropin.exists() and dropin.read_text()!=text:raise ValueError('Unowned stop-policy drop-in: '+str(dropin))
    # Publish every stop condition before stopping any dependency. Conditions
    # prevent Wants/Requires from reviving a deliberately stopped backend at boot.
    for unit in units:
        marker=stopped/unit;dropin=UNIT_DIR/(unit+'.d')/'95-eng-operator-stop.conf'
        if action=='stop':
            marker.write_text('Stopped by ENG service controls\n');marker.chmod(0o644)
            dropin.parent.mkdir(parents=True,exist_ok=True);dropin.write_text('# ENG-OPERATOR-STOP\n[Unit]\nConditionPathExists=!'+marker.as_posix()+'\n');dropin.chmod(0o644)
        else:
            if marker.exists():marker.unlink()
            if dropin.exists():dropin.unlink()
    run('systemctl','daemon-reload')
    if action=='stop':
        for unit in reversed(units):run('systemctl','stop',unit)
        for unit in units:
            if run('systemctl','is-active','--quiet',unit,check=False).returncode==0:raise ValueError('Service is still active: '+unit)
        print('Stopped '+GROUPS[group][0]+'. Start from this menu to resume; accounts/configuration retained.')
    else:
        for unit in units:
            if unit=='frimps-bhttp-alt.service':continue # socket-activated
            run('systemctl','enable','--now',unit)
            run('systemctl','is-active','--quiet',unit)
            run('systemctl','is-enabled','--quiet',unit)
        print('Started '+GROUPS[group][0]+'.')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['start','stop','status','list','menu-status'])
    parser.add_argument('group',nargs='?',choices=GROUPS)
    args=parser.parse_args()
    if args.action=='list':print(json.dumps([{'key':k,'label':v[0]} for k,v in GROUPS.items()]));return
    if sys.platform!='linux' or os.geteuid()!=0:raise ValueError('Run as root on Linux')
    if args.action=='menu-status':menu_status(os.environ.get('V6_STATE_DIR','/etc/frimps-v6'));return
    if not args.group:raise ValueError('Choose a protocol')
    control(args.action,args.group,os.environ.get('V6_STATE_DIR','/etc/frimps-v6'))

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.CalledProcessError) as error:raise SystemExit('Service control failed: '+str(error))
