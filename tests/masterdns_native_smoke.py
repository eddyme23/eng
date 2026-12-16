#!/usr/bin/env python3
"""Explicit Docker/Linux native interop fixture; never touches production state."""
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'SSH-2.0-eng-dispatch-fixture\r\n')
        identity = bytearray()
        while not identity.endswith(b'\n') and len(identity) < 256:
            chunk = self.request.recv(1)
            if not chunk:
                return
            identity.extend(chunk)
        if identity != b'SSH-2.0-eng-dispatch-client\r\n':
            return
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class TCP(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def connect(local, child):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError('Native process exited before listener')
        try:
            return socket.create_connection(('127.0.0.1', local), timeout=1)
        except OSError:
            time.sleep(.05)
    raise RuntimeError('Native listener timeout')


def main():
    if not Path('/.dockerenv').exists():
        raise RuntimeError('Run only in the disposable Docker fixture, never on a VPS')
    processes = []
    with tempfile.TemporaryDirectory() as tmp, TCP(('127.0.0.1', 0), Echo) as echo:
        folder = Path(tmp)
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        log = open(folder / 'native.log', 'wb')
        def launch(command):
            child = subprocess.Popen(list(map(str, command)), stdout=log, stderr=log)
            processes.append(child)
            return child
        target = '127.0.0.1:' + str(echo.server_address[1])
        try:
            subprocess.run(['/artifacts/dnstt/dnstt-server', '-gen-key', '-privkey-file', str(folder / 'dns.key'),
                            '-pubkey-file', str(folder / 'dns.pub')], check=True, stdout=log, stderr=log)
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                            '-nodes', '-days', '1', '-subj', '/CN=eng-dispatch-test',
                            '-keyout', str(folder / 'slip.key'), '-out', str(folder / 'slip.pem')], check=True, stdout=log, stderr=log)
            launch(['/artifacts/dnstt/dnstt-server', '-mtu', '1232', '-udp', '127.0.0.1:15353',
                    '-privkey-file', folder / 'dns.key', 'ns.example.test', target])
            launch(['/native/release/slipstream-server', '--dns-listen-host', '127.0.0.1', '--dns-listen-port', '5300',
                    '--target-address', target, '--domain', 'slip.example.test', '--cert', folder / 'slip.pem',
                    '--key', folder / 'slip.key', '--max-connections', '8'])
            import importlib.util
            spec = importlib.util.spec_from_file_location('md', '/repo/masterdns-manage.py')
            md = importlib.util.module_from_spec(spec);spec.loader.exec_module(md)
            key = '0123456789abcdef0123456789abcdef'
            (folder / 'md.key').write_text(key)
            server = md.server_config('md.example.test', folder / 'md.key').replace('FORWARD_PORT = 22', 'FORWARD_PORT = '+target.rsplit(':',1)[1])
            (folder / 'md.toml').write_text(server)
            launch(['/masterdns/masterdns-server', '-config', folder / 'md.toml', '-nowait'])
            config = {'listen': '127.0.0.1:1053', 'routes': [
                {'domain': 'ns.example.test', 'target': '127.0.0.1:15353'},
                {'domain': 'slip.example.test', 'target': '127.0.0.1:5300'},
                {'domain': 'md.example.test', 'target': '127.0.0.1:15354'}]}
            (folder / 'dispatcher.json').write_text(json.dumps(config))
            launch(['/masterdns/frimps-dns-dispatch', '--config', folder / 'dispatcher.json'])
            time.sleep(.5)
            def test(mode):
                local = port()
                if mode == 'masterdns':
                    (folder / 'md-client.toml').write_text(md.client_config('md.example.test',key,local))
                    (folder / 'resolvers.txt').write_text(('127.0.0.1:15354' if '--direct' in sys.argv else '127.0.0.1:1053') + '\n')
                    command = ['/masterdns/masterdns-client', '-config', folder / 'md-client.toml', '-resolvers', folder / 'resolvers.txt']
                elif mode == 'dnstt':
                    resolver = '127.0.0.1:15353' if '--direct' in sys.argv else '127.0.0.1:1053'
                    command = ['/artifacts/dnstt/dnstt-client', '-udp', resolver,
                               '-pubkey-file', folder / 'dns.pub', 'ns.example.test', '127.0.0.1:' + str(local)]
                else:
                    resolver = '127.0.0.1:5300' if '--direct' in sys.argv else '127.0.0.1:1053'
                    command = ['/native/release/slipstream-client', mode, resolver,
                               '--domain', 'slip.example.test', '--cert', folder / 'slip.pem',
                               '--tcp-listen-host', '127.0.0.1', '--tcp-listen-port', str(local)]
                child = launch(command)
                for _ in range(3):
                    with connect(local, child) as stream:
                        stream.settimeout(30)
                        # Slipstream allocates a QUIC stream on first TCP data.
                        # Real SSH clients send their identification before waiting.
                        stream.sendall(b'SSH-2.0-eng-dispatch-client\r\n')
                        banner = bytearray()
                        while not banner.endswith(b'\n'):
                            chunk = stream.recv(1)
                            if not chunk:
                                raise AssertionError('Missing raw SSH fixture banner')
                            banner.extend(chunk)
                        if not banner.startswith(b'SSH-2.0-'):
                            raise AssertionError('Invalid banner')
                        payload = os.urandom(262144)
                        errors = []
                        def send():
                            try:
                                stream.sendall(payload)
                                # DNSTT stream EOF is not assumed to preserve TCP half-close.
                                if mode != 'dnstt':
                                    stream.shutdown(socket.SHUT_WR)
                            except Exception as error:
                                errors.append(error)
                        writer = threading.Thread(target=send, daemon=True)
                        writer.start()
                        actual = bytearray()
                        while len(actual) < len(payload):
                            chunk = stream.recv(65536)
                            if not chunk:
                                break
                            actual.extend(chunk)
                        writer.join(5)
                        if errors or actual != payload:
                            raise AssertionError('Encrypted integrity/half-close failure: ' + mode)
                return mode + ': 3 streams x256KiB integrity and raw SSH fixture banner PASS'
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                for result in pool.map(test, ['dnstt', '--resolver', '--authoritative', 'masterdns']):
                    print(result, flush=True)
            route = 'direct backends' if '--direct' in sys.argv else 'one dispatcher UDP endpoint'
            log.flush()
            if key in (folder / 'native.log').read_text(errors='replace'):
                raise AssertionError('MasterDNS ERROR-level fixture log exposed transport key')
            print('All three native protocols simultaneously passed ' + route + '; SSH authentication/browsing not tested.', flush=True)
        except Exception:
            log.flush()
            # Only fixture-generated logs; no production keys or account credentials.
            print((folder / 'native.log').read_text(errors='replace')[-4000:])
            raise
        finally:
            for child in reversed(processes):
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            echo.shutdown()
            log.close()


if __name__ == '__main__':
    main()
