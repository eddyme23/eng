"""Docker-only current TG Go ping client + ENG Python server + real OpenSSH."""
import os
import json
from pathlib import Path
import secrets
import signal
import shutil
import subprocess
import sys
import tempfile
import threading
import time


def main():
    assert Path('/.dockerenv').exists()
    children = []
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        def run(*args, **kwargs):
            return subprocess.run(args, check=True, capture_output=True, timeout=120, **kwargs)
        password = secrets.token_urlsafe(24)
        run('useradd', '-m', '-s', '/bin/sh', 'eicfixture')
        run('chpasswd', input=('eicfixture:' + password + '\n').encode())
        for name in ('host', 'ca', 'client'):
            run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(root / name))
        run('ssh-keygen', '-q', '-s', str(root / 'ca'), '-I', 'eic-fixture', '-n', 'eicfixture', '-V', '-1m:+1h', str(root / 'client.pub'))
        Path('/run/sshd').mkdir(exist_ok=True)
        (root / 'revoked').write_text('')
        (root / 'sshd.conf').write_text(f'''ListenAddress 127.0.0.1
Port 22
HostKey {root}/host
PidFile {root}/sshd.pid
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
TrustedUserCAKeys {root}/ca.pub
RevokedKeys {root}/revoked
AuthorizedKeysFile none
AllowUsers eicfixture
AllowTcpForwarding local
PermitTTY no
LogLevel ERROR
''')
        def start(args, **kwargs):
            p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
            children.append(p)
            return p
        start(['/usr/sbin/sshd', '-D', '-e', '-f', str(root / 'sshd.conf')])
        server_command = ['python3', os.environ.get('EIC_FIXTURE_SERVER', '/repo/icmp-stream.py'), '--listen', '127.0.0.1']
        if '--faults' in sys.argv:
            fault_stats = root / 'fault-stats.json'
            wrapper = root / 'fault-server.py'
            wrapper.write_text('''import importlib.util,json,pathlib,sys
s=importlib.util.spec_from_file_location('eic','/repo/icmp-stream.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
stats={'requests':0,'dropped':0,'replies':0,'badChecksum':0}
original_handle=m.Engine.handle
original_checksum=m.checksum
def handle(self,raw,source):
 stats['requests']+=1
 if stats['requests']%11==0:
  stats['dropped']+=1;return None
 return original_handle(self,raw,source)
def checksum(data):
 result=original_checksum(data)
 if data[:2]==b'\\x00\\x00':
  stats['replies']+=1
  if stats['replies']%13==0:stats['badChecksum']+=1;result^=1
 pathlib.Path(sys.argv[1]).write_text(json.dumps(stats))
 return result
m.Engine.handle=handle;m.checksum=checksum
stats_path=sys.argv[1];sys.argv=['eic','--listen','127.0.0.1']
# Keep the path outside argv consumed by main.
def save_checksum(data):
 old=sys.argv;sys.argv=['fixture',stats_path]
 try:return checksum(data)
 finally:sys.argv=old
m.checksum=save_checksum
m.main()
''')
            server_command = ['python3', str(wrapper), str(fault_stats)]
        carrier = start(server_command)
        shutil.copyfile(os.environ.get('EIC_FIXTURE_CLIENT', '/fixture/icmp-client'), '/tmp/eic-client')
        os.chmod('/tmp/eic-client', 0o755)
        def unprivileged():
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
        start(['/tmp/eic-client', '-server', '127.0.0.1', '-listen', '127.0.0.1:19095'], preexec_fn=unprivileged)
        time.sleep(.7)
        hostkey = (root / 'host.pub').read_text().split()
        (root / 'known_hosts').write_text('[127.0.0.1]:19095 ' + ' '.join(hostkey[:2]) + '\n')
        (root / 'askpass').write_text('#!/bin/sh\nprintf "%s\\n" "$EIC_FIXTURE_PASSWORD"\n')
        (root / 'askpass').chmod(0o700)
        args = ['ssh', '-F', '/dev/null', '-p', '19095', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=' + str(root / 'known_hosts'), '-o', 'ConnectTimeout=10',
                '-o', 'IdentitiesOnly=yes']
        env = dict(os.environ, SSH_ASKPASS=str(root / 'askpass'), SSH_ASKPASS_REQUIRE='force', DISPLAY=':fixture', EIC_FIXTURE_PASSWORD=password)
        try:
            modes = ('password', 'certificate') * (2 if '--repeat' in sys.argv else 1)
            for index, mode in enumerate(modes):
                if '--restart' in sys.argv and index == 1:
                    carrier.terminate()
                    carrier.wait(timeout=5)
                    carrier = start(server_command)
                    time.sleep(.2)
                payload_size = int(os.environ.get('EIC_FIXTURE_BYTES', '8192' if '--faults' in sys.argv else '65536'))
                if not 256 <= payload_size <= 1048576:
                    raise ValueError('Fixture payload outside256..1048576')
                payload = (bytes(range(256)) * ((payload_size + 255) // 256))[:payload_size]
                auth = ['-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no'] if mode == 'password' else ['-o', 'BatchMode=yes', '-i', str(root / 'client')]
                download = os.environ.get('EIC_FIXTURE_DIRECTION') == 'download'
                command = "python3 -c 'import sys;sys.stdout.buffer.write((bytes(range(256))*%d)[:%d])'" % ((payload_size + 255) // 256, payload_size) if download else 'cat'
                try:
                    started = time.monotonic()
                    result = run(*(args + auth + ['eicfixture@127.0.0.1', command]), input=b'' if download else payload, env=env)
                except subprocess.CalledProcessError as error:
                    print(error.stderr.decode(errors='replace')[-1200:], flush=True)
                    raise
                assert result.stdout == payload
                elapsed = time.monotonic() - started
                print('PASS actual TG Go unprivileged ping client + ENG raw server + pinned OpenSSH ' + mode + ' auth +' + str(len(payload)) + ' bytes integrity/half-close; seconds=%.3f effectiveKiBps=%.2f (includesSSHsetup)' % (elapsed, len(payload) / elapsed / 1024), flush=True)
                # Queue a fresh connection immediately; current TG client owns
                # sequential cleanup rather than rejecting a concurrent accept.
            network_stats = Path('/tmp/eic-network-stats.json')
            if network_stats.exists():
                stats = json.loads(network_stats.read_text())
                if os.environ.get('EIC_TEST_FAULTS') == '1':
                    assert stats['dropped'] > 0 and stats['reordered'] > 0
                print('Controlled network fixture counters: ' + json.dumps(stats), flush=True)
            if '--faults' in sys.argv:
                stats = json.loads(fault_stats.read_text())
                assert stats['dropped'] > 0 and stats['badChecksum'] > 0
                print('PASS controlled request loss and invalid-checksum responses: ' + json.dumps(stats), flush=True)
            if '--extended' in sys.argv:
                auth = ['-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no']
                payload = b'ICMP idle and outage integrity\n' * 128
                result = run(*(args + auth + ['eicfixture@127.0.0.1', 'sleep 65; cat']), input=payload, env=env)
                assert result.stdout == payload
                print('PASS same authenticated SSH connection after65s backend idle', flush=True)
                def outage():
                    time.sleep(2)
                    carrier.send_signal(signal.SIGSTOP)
                    time.sleep(8)
                    carrier.send_signal(signal.SIGCONT)
                fault = threading.Thread(target=outage)
                fault.start()
                result = run(*(args + auth + ['eicfixture@127.0.0.1', 'sleep 12; cat']), input=payload, env=env)
                fault.join()
                assert result.stdout == payload
                print('PASS same authenticated SSH connection after8s carrier process outage; kernel Echo replies remained enabled', flush=True)
                run('ssh-keygen', '-q', '-k', '-f', str(root / 'revoked.krl'), str(root / 'client.pub'))
                os.replace(root / 'revoked.krl', root / 'revoked')
                result = subprocess.run(args + ['-o', 'BatchMode=yes', '-i', str(root / 'client'), 'eicfixture@127.0.0.1', 'true'], capture_output=True, timeout=30)
                assert result.returncode == 255 and b'Permission denied' in result.stderr
                print('PASS revoked SSH certificate rejected on fresh ICMP connection (does not terminate already authenticated SSH)', flush=True)
        finally:
            for p in reversed(children):
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


if __name__ == '__main__':
    main()
