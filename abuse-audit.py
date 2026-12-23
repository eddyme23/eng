#!/usr/bin/env python3
"""Report ENG abuse-investigation evidence without modifying the host."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess


def read_json(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        print(f'{path.name}: absent')
    except (OSError, ValueError):
        print(f'{path.name}: unavailable or invalid JSON')
    return None


def query(*command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        print(f'{command[0]}: unavailable or timed out')
        return None
    if result.returncode:
        print(f'{command[0]}: query failed ({result.returncode})')
        return None
    return result.stdout


def accounts(state):
    print('\nAccount inventory (private report)')
    for filename in ('ssh-users.json', 'openvpn-users.json', 'openvpn-certificates.json', 'xray-users.json'):
        data = read_json(state / filename)
        groups = data if isinstance(data, dict) else {filename: data}
        for group, entries in groups.items():
            if not isinstance(entries, list):
                continue
            print(f'{filename} / {group}: {len(entries)} records')
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                summary = {key: entry[key] for key in ('id', 'name', 'expiresAt', 'notAfter', 'status')
                           if isinstance(entry.get(key), str)}
                print(json.dumps(summary))


def xray(state):
    print('\nXray outbound policy on disk')
    config = read_json(state / 'xray.json')
    if not isinstance(config, dict):
        return
    outbounds = config.get('outbounds', [])
    blocked = {item.get('tag') for item in outbounds if item.get('protocol') == 'blackhole'}
    print('Outbound order:', json.dumps([
        {key: item.get(key) for key in ('tag', 'protocol')} for item in outbounds
    ]))
    routing = config.get('routing', {})
    print('Domain strategy:', routing.get('domainStrategy', 'AsIs (default)'))
    for index, rule in enumerate(routing.get('rules', []), 1):
        if rule.get('outboundTag') in blocked:
            print(f'Block rule {index}:', json.dumps({
                key: rule[key] for key in ('ip', 'port', 'network', 'domain', 'inboundTag') if key in rule
            }))
    stats = config.get('policy', {}).get('levels', {})
    print('Stats object present:', 'stats' in config)
    print('Per-user stats configured:', any(
        level.get('statsUserUplink') or level.get('statsUserDownlink') for level in stats.values()
    ))
    endpoint = config.get('api', {}).get('listen', '')
    if not re.fullmatch(r'127\.0\.0\.1:1311[12]', endpoint):
        print('ENG loopback counter endpoint unavailable.')
        return
    output = query('/usr/local/libexec/frimps-xray', 'api', 'statsquery',
                   f'--server={endpoint}', '--pattern=user')
    if output is None:
        return
    try:
        counters = json.loads(output).get('stat', [])
    except (ValueError, AttributeError):
        print('Counter response was unreadable.')
        return
    if not counters:
        print('No user counters returned. This does not establish zero traffic.')
    for counter in counters:
        name = counter.get('name', '')
        if re.fullmatch(r'user>>>[^\r\n]+>>>traffic>>>(uplink|downlink)', name):
            print(json.dumps({'counter': name, 'bytes': counter.get('value', 0)}))
    print('Counters are in memory. Matching account labels aggregate across inbounds.')


def authentication(since):
    print('\nRecent SSH authentication events (journal, latest 2000 lines)')
    journal = query('journalctl', '--since', since, '--utc', '--no-pager', '-n', '2000',
                    '-u', 'ssh.service', '-u', 'dropbear.service', '-u', 'frimps-v6-ssh-backend.service')
    if journal is None:
        return
    accepted = Counter()
    failures = 0
    for line in journal.splitlines():
        match = re.search(r'Accepted \S+ for (\S+) from ', line)
        if match:
            accepted[match[1]] += 1
        elif re.search(r'Failed \S+ for |authentication fail|bad password attempt', line, re.I):
            failures += 1
    print('Accepted OpenSSH events by account:', json.dumps(dict(accepted)))
    print('Matching failure log lines:', failures)
    print('Counts cover retained journal entries and do not establish outbound activity.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--since', default='24 hours ago', help='journal start time')
    args = parser.parse_args()
    state = Path(os.environ.get('V6_STATE_DIR', '/etc/frimps-v6'))
    print('\nENG primary domain')
    routes = read_json(state / 'routes.json')
    if isinstance(routes, dict):
        print(json.dumps(routes.get('primaryDomain')))
    print('\nTCP/UDP listeners (local snapshot)')
    listeners = query('ss', '-H', '-lntup')
    if listeners is not None:
        print(listeners.rstrip())
    print('\nHAProxy route directives on disk')
    try:
        for line in Path('/etc/haproxy/haproxy.cfg').read_text().splitlines():
            if re.match(r'^\s*(frontend|backend|bind|use_backend|default_backend)\s', line):
                print(line.strip())
    except OSError:
        print('HAProxy configuration unavailable.')
    accounts(state)
    xray(state)
    authentication(args.since)


if __name__ == '__main__':
    main()
