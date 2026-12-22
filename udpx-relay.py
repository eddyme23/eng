#!/usr/bin/env python3
"""ENG UDPx confirmed-v1 relay. OpenVPN supplies account authentication."""
import argparse
import hashlib
import hmac
import os
import selectors
import signal
import socket
import time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def digest(value):
    return hashlib.sha256(value).digest()


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def startup_packet(data):
    dns = len(data) == 26 and data[2:] == bytes.fromhex('0100000100000000000008') + b'bing.com' + bytes.fromhex('0000010001')
    stun = len(data) == 20 and data[:8] == bytes.fromhex('000100002112a442')
    return dns or stun


class Relay:
    def __init__(self, listen, upstream, key, max_sessions=256, idle=180, extra_ports=()):
        self.key, self.upstream = key, upstream
        self.limit, self.idle = max_sessions, idle
        self.sessions, self.rates = {}, {}
        self.selector = selectors.DefaultSelector()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(listen)
        self.sock.setblocking(False)
        self.selector.register(self.sock, selectors.EVENT_READ, None)
        self.listeners = [self.sock]
        try:
            for port in extra_ports:
                if not 1 <= port <= 65535 or port in [s.getsockname()[1] for s in self.listeners]:
                    raise ValueError('Invalid or duplicate additional UDP listener')
                extra = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self.listeners.append(extra)
                extra.bind((listen[0], port))
                extra.setblocking(False)
                self.selector.register(extra, selectors.EVENT_READ, None)
        except BaseException:
            for listener in self.listeners:
                listener.close()
            self.selector.close()
            raise
        self.running = True
        self.tokens, self.refill = 40., time.monotonic()

    def drop(self, addr):
        session = self.sessions.pop(addr, None)
        if session:
            self.selector.unregister(session['socket'])
            session['socket'].close()

    def session_id(self, addr, ingress):
        return addr if ingress is self.sock else (ingress.getsockname()[1], addr)

    def hello(self, data, addr, ingress=None):
        ingress = self.sock if ingress is None else ingress
        sid = self.session_id(addr, ingress)
        now = time.monotonic()
        existing = self.sessions.get(sid)
        if existing and existing['hello'] == data and now-existing['created'] <= 15:
            try:
                ingress.sendto(existing['reply'], addr)
            except OSError:
                pass
            return
        self.tokens = min(40., self.tokens + (now-self.refill)*20)
        self.refill = now
        last, count = self.rates.get(addr[0], (now, 0))
        if now-last >= 1:
            last, count = now, 0
        if self.tokens < 1 or count >= 5:
            return
        if addr[0] not in self.rates and len(self.rates) >= 1024:
            return
        self.rates[addr[0]] = (last, count+1)
        self.tokens -= 1
        if sid not in self.sessions and len(self.sessions) >= self.limit:
            return
        try:
            ephemeral = X25519PrivateKey.generate()
            ee = ephemeral.exchange(X25519PublicKey.from_public_bytes(data[33:65]))
            ss = self.key.exchange(X25519PublicKey.from_public_bytes(data[1:33]))
        except ValueError:
            return
        prefix = b'\x12' + os.urandom(4) + public(ephemeral)
        reply = prefix + hmac.new(digest(ee+ss+b'udpx-confirm-v1'), data+prefix, hashlib.sha256).digest()
        shared = digest(ee+ss)
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            upstream.connect(self.upstream)
            upstream.setblocking(False)
            self.drop(sid)
            self.selector.register(upstream, selectors.EVENT_READ, sid)
            self.sessions[sid] = dict(socket=upstream, ingress=ingress, peer=addr, fast=data[0]==0x13,
                rx=ChaCha20Poly1305(digest(shared+b'udpa-c2s')),
                tx=ChaCha20Poly1305(digest(shared+b'udpa-s2c')),
                high=0, window=0, seq=0, seen=now,
                hello=data, reply=reply, created=now)
            ingress.sendto(reply, addr)
        except OSError:
            if sid in self.sessions:
                self.drop(sid)
            else:
                upstream.close()

    def incoming(self, data, addr, ingress=None):
        ingress = self.sock if ingress is None else ingress
        if startup_packet(data):
            return
        if len(data)==65 and data[0] in (0x11, 0x13):
            self.hello(data, addr, ingress)
            return
        s = self.sessions.get(self.session_id(addr, ingress))
        if not s or not data or data[0]!=0x10:
            return
        if s['fast']:
            payload = data[1:]
        else:
            if len(data)<30 or data[1:5]!=b'\0'*4:
                return
            seq = int.from_bytes(data[5:13], 'big')
            age = s['high']-seq
            if not seq or (age>=0 and (age>=64 or s['window'] & (1<<age))):
                return
            try:
                payload = s['rx'].decrypt(data[1:13], data[13:], None)
            except Exception:
                return
            if seq>s['high']:
                shift=seq-s['high']
                s['window']=1 if shift>=64 else ((s['window']<<shift)|1)&((1<<64)-1)
                s['high']=seq
            else:
                s['window'] |= 1<<age
        if not payload or len(payload)>65478:
            return
        s['seen']=time.monotonic()
        try:
            s['socket'].send(payload)
        except OSError:
            pass

    def run(self):
        try:
            while self.running:
                for event, _ in self.selector.select(1):
                    try:
                        if event.data is None:
                            packet, addr=event.fileobj.recvfrom(65535)
                            self.incoming(packet, addr, event.fileobj)
                        else:
                            addr=event.data
                            s=self.sessions.get(addr)
                            if not s:
                                continue
                            payload=event.fileobj.recv(65478)
                            s['seen']=time.monotonic()
                            if s['fast']:
                                wire=b'\x10'+payload
                            else:
                                s['seq']+=1
                                nonce=b'\0'*4+s['seq'].to_bytes(8,'big')
                                wire=b'\x10'+nonce+s['tx'].encrypt(nonce,payload,None)
                            s['ingress'].sendto(wire,s['peer'])
                    except OSError:
                        pass
                now=time.monotonic()
                for addr,s in list(self.sessions.items()):
                    if now-s['seen']>self.idle:
                        self.drop(addr)
                self.rates={ip:value for ip,value in self.rates.items() if now-value[0]<2}
        finally:
            for addr in list(self.sessions):
                self.drop(addr)
            self.selector.close()
            for listener in self.listeners:
                listener.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--listen',default='127.0.0.1')
    p.add_argument('--port',type=int,default=5455)
    p.add_argument('--extra-port',type=int,action='append',default=[])
    p.add_argument('--upstream-port',type=int,default=1194)
    p.add_argument('--key-file',required=True)
    args=p.parse_args()
    key=X25519PrivateKey.from_private_bytes(Path(args.key_file).read_bytes())
    relay=Relay((args.listen,args.port),('127.0.0.1',args.upstream_port),key,extra_ports=args.extra_port)
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig,lambda *_:setattr(relay,'running',False))
    relay.run()


if __name__=='__main__':
    main()
