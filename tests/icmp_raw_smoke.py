"""Disposable Linux raw ICMP + unprivileged ping-socket proof; no VPS use."""
import importlib.util
import os
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

spec = importlib.util.spec_from_file_location('eic', Path(__file__).resolve().parents[1] / 'icmp-stream.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def client():
    assert os.getuid() == 65534
    wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    wire.settimeout(.5)
    wire.connect(('127.0.0.1', 0))
    counter = 0
    reflections = 0
    def exchange(raw, expected):
        nonlocal counter, reflections
        counter += 1
        packet = struct.pack('!BBHHH', 8, 0, 0, 77, counter & 65535) + raw
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            wire.send(packet)
            until = time.monotonic() + .5
            while time.monotonic() < until:
                try:
                    reply = wire.recv(2048)
                except socket.timeout:
                    break
                if len(reply) < 72 or reply[0] != 0:
                    continue
                try:
                    parsed = m.decode(reply[8:], 1)
                except ValueError:
                    reflections += 1
                    continue
                if parsed['kind'] == expected:
                    assert len(reply) <= len(packet)
                    return parsed
        raise AssertionError('ICMP response timeout')
    nonce = secrets.token_bytes(16)
    request = lambda kind, sid, **kw: m.encode(kind, sid, role=0, **kw)
    challenge = exchange(request(m.HELLO, nonce), m.CHALLENGE)
    opening = request(m.OPEN, nonce, body=challenge['body'][:4], cookie=challenge['body'][4:])
    sid = exchange(opening, m.OPENED)['sid']
    assert exchange(opening, m.OPENED)['sid'] == sid
    # Real fixed SSH22 target sends a banner; this fixture echoes subsequent bytes.
    rx = 0
    for _ in range(20):
        response = exchange(request(m.EXCHANGE, sid), m.EXCHANGE)
        if response['body']:
            assert response['body'] == b'SSH-2.0-ENG-EIC-fixture\r\n'
            rx = len(response['body'])
            break
        time.sleep(.01)
    assert rx
    payload = bytes(range(256)) * 1024
    sent = 0
    received = bytearray()
    deadline = time.monotonic() + 60
    while len(received) < len(payload) and time.monotonic() < deadline:
        part = payload[sent:sent + 960]
        response = exchange(request(m.EXCHANGE, sid, seq=sent, ack=rx, body=part), m.EXCHANGE)
        sent = max(sent, response['ack'])
        if response['seq'] == rx:
            received.extend(response['body'])
            rx += len(response['body'])
    assert received == payload
    response = exchange(request(m.EXCHANGE, sid, seq=sent, ack=rx, flags=m.FIN), m.EXCHANGE)
    assert response['ack'] == sent + 1 and response['flags'] & m.FIN_ACK
    exchange(request(m.CLOSED, sid), m.CLOSED)
    print('PASS unprivileged Linux ping socket -> raw EIC1 -> fixedSSH22 fixture; 256KiB integrity, duplicateOPEN, FIN, reflected kernel replies ignored=' + str(reflections), flush=True)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'SSH-2.0-ENG-EIC-fixture\r\n')
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


if __name__ == '__main__':
    assert Path('/.dockerenv').exists(), 'Docker only'
    if '--client' in sys.argv:
        client()
    else:
        with socketserver.ThreadingTCPServer(('127.0.0.1', 22), Echo) as backend:
            threading.Thread(target=backend.serve_forever, daemon=True).start()
            server = subprocess.Popen([sys.executable, str(Path(__file__).resolve().parents[1] / 'icmp-stream.py'), '--listen', '127.0.0.1'])
            try:
                time.sleep(.3)
                def unprivileged():
                    os.setgroups([])
                    os.setgid(65534)
                    os.setuid(65534)
                subprocess.run([sys.executable, __file__, '--client'], preexec_fn=unprivileged, check=True, timeout=90)
            finally:
                server.terminate()
                server.wait(timeout=5)
                backend.shutdown()
