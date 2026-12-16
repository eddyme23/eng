#!/usr/bin/env python3
"""Original experimental EIC1 carrier. Fixed SSH22 backend; no TUN/NAT/sysctls."""
import argparse
import collections
import errno
import hashlib
import hmac
import ipaddress
import os
import secrets
import select
import socket
import struct
import time

HEADER = struct.Struct('!4sBBBB16sQQHHI16s')
HELLO, CHALLENGE, OPEN, OPENED, EXCHANGE, CLOSED, ERROR = range(1, 8)
FIN, FIN_ACK = 1, 2
LIMIT = 32768
ZERO = bytes(16)


def decode(raw, role=0):
    if not 64 <= len(raw) <= 1024:
        raise ValueError('length')
    magic, version, actual, kind, flags, sid, seq, ack, length, credit, reserved, cookie = HEADER.unpack(raw[:64])
    if magic != b'EIC1' or version != 1 or actual != role or kind not in range(1, 8):
        raise ValueError('protocol')
    if flags & ~3 or reserved or length > 960 or 64 + length > len(raw) or credit > LIMIT:
        raise ValueError('bounds')
    if kind != OPEN and cookie != ZERO:
        raise ValueError('cookie field')
    return dict(kind=kind, flags=flags, sid=sid, seq=seq, ack=ack,
                credit=credit, cookie=cookie, body=raw[64:64 + length])


def encode(kind, sid, body=b'', seq=0, ack=0, flags=0, credit=LIMIT, cookie=ZERO, role=1, size=1024):
    if not 64 + len(body) <= size <= 1024:
        raise ValueError('response size')
    return (HEADER.pack(b'EIC1', 1, role, kind, flags, sid, seq, ack, len(body), credit, 0, cookie) + body).ljust(size, b'\0')


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


class Session:
    def __init__(self, source, backend, now):
        self.source, self.backend = source, backend
        self.last, self.progress = now, now
        self.rx = 0
        self.pending = {}  # bounded byte offsets: <=32768 entries
        self.write = bytearray()
        self.fin_at = None
        self.rx_fin = False
        self.shutdown = False
        self.tx = bytearray()
        self.tx_base = self.tx_sent = 0
        self.tx_eof = False
        self.tx_fin_sent = False
        self.tx_fin_seq = None
        self.tx_fin_acked = False
        self.dead = False
        self.flights = collections.OrderedDict()
        self.rto = 1.
        self.srtt = self.rttvar = None

    def close(self):
        self.dead = True
        self.backend.close()

    def accept(self, p, now):
        # Validate all ACK/body/window constraints before mutating any stream state.
        ack, seq, body = p['ack'], p['seq'], p['body']
        highest = self.tx_fin_seq + 1 if self.tx_fin_sent else self.tx_sent
        if ack > highest:
            raise ValueError('ack')
        if p['flags'] & FIN_ACK and not (self.tx_fin_sent and ack == highest):
            raise ValueError('fin ack')
        end = seq + len(body)
        if end >= (1 << 64) - 1 or seq > self.rx + LIMIT or end > self.rx + LIMIT:
            raise ValueError('window')
        if self.rx_fin and (body or p['flags'] & FIN) and end >= self.rx:
            raise ValueError('after fin')
        proposed_fin = end if p['flags'] & FIN else self.fin_at
        if self.fin_at is not None and p['flags'] & FIN and self.fin_at != end:
            raise ValueError('conflicting fin')
        if proposed_fin is not None and any(offset >= proposed_fin for offset in self.pending):
            raise ValueError('data beyond fin')
        if self.fin_at is not None and (body or p['flags'] & FIN) and end > self.fin_at:
            raise ValueError('after fin')
        additions = {}
        for offset, value in enumerate(body, seq):
            if offset < self.rx:
                continue  # Already durably accepted; no replay to SSH.
            if offset in self.pending and self.pending[offset] != value:
                raise ValueError('overlap')
            if offset not in self.pending:
                additions[offset] = value
        if len(self.pending) + len(additions) + len(self.write) > 65536:
            raise ValueError('buffer')
        if ack > self.tx_base:
            # A cumulative ACK covering a retransmission cannot identify which
            # transmission it acknowledges. Exclude the entire ACK's samples,
            # including later chunks held behind that gap (Karn ambiguity).
            ambiguous = any(end <= ack and retransmitted for end, _, retransmitted in self.flights.values())
            for offset, segment in list(self.flights.items()):
                end_offset, sent_at, retransmitted = segment
                if end_offset <= ack:
                    del self.flights[offset]
                    if not retransmitted and not ambiguous:
                        sample = max(.001, now - sent_at)
                        if self.srtt is None:
                            self.srtt, self.rttvar = sample, sample / 2
                        else:
                            self.rttvar = .75 * self.rttvar + .25 * abs(self.srtt - sample)
                            self.srtt = .875 * self.srtt + .125 * sample
                        self.rto = max(.5, min(5., self.srtt + 4 * self.rttvar))
                elif offset < ack:
                    del self.flights[offset]
                    self.flights[ack] = (end_offset, sent_at, True)
            self.flights = collections.OrderedDict(sorted(self.flights.items()))
            consumed = min(ack - self.tx_base, len(self.tx))
            del self.tx[:consumed]
            self.tx_base = ack
            self.progress = now
        if p['flags'] & FIN_ACK:
            self.tx_fin_acked = True
        self.pending.update(additions)
        self.fin_at = proposed_fin
        before = self.rx
        while self.rx in self.pending:
            self.write.append(self.pending.pop(self.rx))
            self.rx += 1
        if self.fin_at == self.rx and not self.rx_fin:
            self.rx += 1
            self.rx_fin = True
        if before != self.rx:
            self.progress = now
        self.last = now

    def pump(self):
        if self.dead:
            return
        try:
            readable, writable, exceptional = select.select(
                [] if self.tx_eof or len(self.tx) >= 65536 else [self.backend],
                [self.backend] if self.write or (self.rx_fin and not self.shutdown) else [],
                [self.backend], 0)
            if exceptional:
                raise OSError('backend')
            if writable:
                if self.write:
                    n = self.backend.send(self.write)
                    del self.write[:n]
                if self.rx_fin and not self.write and not self.shutdown:
                    self.backend.shutdown(socket.SHUT_WR)
                    self.shutdown = True
            # A successful uplink write may make a backend reply ready after
            # the first select snapshot. Recheck without waiting or delaying
            # other sessions; do not reply empty solely due to that old snapshot.
            can_read = not self.tx_eof and len(self.tx) < 65536
            if can_read and (readable or select.select([self.backend], [], [], 0)[0]):
                data = self.backend.recv(min(16384, 65536 - len(self.tx)))
                if data:
                    self.tx.extend(data)
                else:
                    self.tx_eof = True
        except BlockingIOError:
            pass
        except OSError:
            self.close()

    def reply(self, sid, request, size, now=None):
        if self.dead:
            return encode(CLOSED, sid, size=size)
        now = time.monotonic() if now is None else now
        seq = self.tx_sent
        retransmit = False
        oldest = next(iter(self.flights.items()), None)
        if oldest and now - oldest[1][1] >= self.rto:
            seq = oldest[0]
            retransmit = True
        offset = max(0, seq - self.tx_base)
        outstanding = max(0, self.tx_sent - self.tx_base)
        credit = max(0, min(LIMIT, request['credit']) - outstanding)
        if retransmit:
            # Retransmitting the missing oldest bytes frees the receiver's
            # reorder window; a shrunken advertised credit must not deadlock it.
            credit = max(0, oldest[1][0] - seq)
        n = min(960, size - 64, credit, max(0, len(self.tx) - offset))
        body = bytes(self.tx[offset:offset + n])
        self.tx_sent = max(self.tx_sent, seq + n)
        flags = FIN_ACK if self.rx_fin else 0
        # FIN is sent exactly after all previous bytes have been sent. It stays
        # in the retransmission ledger until a cumulative ACK consumes it.
        fin_here = self.tx_eof and seq + n == self.tx_base + len(self.tx)
        fin_credit = retransmit or outstanding + n < min(LIMIT, request['credit'])
        if fin_here and fin_credit and not self.tx_fin_acked and (not self.tx_fin_sent or retransmit):
            flags |= FIN
            self.tx_fin_sent = True
            self.tx_fin_seq = seq + n
        end = seq + n + int(bool(flags & FIN))
        if n or flags & FIN:
            if retransmit:
                self.rto = min(5., self.rto * 2)
                self.flights[seq] = (max(end, oldest[1][0]), now, True)
            else:
                self.flights[seq] = (end, now, False)
            self.flights = collections.OrderedDict(sorted(self.flights.items()))
        credit = max(0, min(LIMIT, 65536 - len(self.write) - len(self.pending)))
        return encode(EXCHANGE, sid, body, seq, self.rx, flags, credit, size=size)


class Engine:
    def __init__(self, connector=None, clock=time.monotonic, wall=time.time):
        self.secret = secrets.token_bytes(32)
        self.sessions = {}
        self.opens = collections.OrderedDict()
        self.rates = collections.OrderedDict()
        self.global_rate = [clock(), 0]
        self.clock, self.wall = clock, wall
        self.connector = connector or self.connect_ssh

    @staticmethod
    def connect_ssh():
        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend.setblocking(False)
        result = backend.connect_ex(('127.0.0.1', 22))
        if result not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
            backend.close()
            raise OSError('SSH22 unavailable')
        return backend

    def cookie(self, source, nonce, bucket):
        return hmac.new(self.secret, b'EIC1-cookie' + socket.inet_aton(source) + nonce + struct.pack('!I', bucket), hashlib.sha256).digest()[:16]

    def allowed(self, source, now):
        if now - self.global_rate[0] >= 1:
            self.global_rate = [now, 0]
        if self.global_rate[1] >= 2000:
            return False
        self.global_rate[1] += 1
        old = self.rates.pop(source, [now, 0])
        if now - old[0] >= 1:
            old = [now, 0]
        old[1] += 1
        self.rates[source] = old
        while len(self.rates) > 1024:
            self.rates.popitem(last=False)
        return old[1] <= 200

    def tick(self):
        now = self.clock()
        for key, (sid, expiry) in list(self.opens.items()):
            if expiry < now:
                del self.opens[key]
        for sid, session in list(self.sessions.items()):
            was_idle = not (session.write or session.pending or session.tx or
                            (session.tx_fin_sent and not session.tx_fin_acked))
            session.pump()
            if was_idle:
                session.progress = now
            outstanding = bool(session.write or session.pending or session.tx or
                               (session.tx_fin_sent and not session.tx_fin_acked))
            if session.dead or now - session.last > 120 or (outstanding and now - session.progress > 20):
                session.close()
                del self.sessions[sid]

    def handle(self, raw, source):
        now = self.clock()
        if not self.allowed(source, now):
            return None
        try:
            p = decode(raw)
        except (ValueError, struct.error):
            return None
        size, kind, nonce = len(raw), p['kind'], p['sid']
        if kind in (HELLO, OPEN):
            if p['flags'] or p['seq'] or p['ack']:
                return None
            bucket = int(self.wall() // 30)
            if kind == HELLO:
                if p['body'] or size < 84:
                    return None
                return encode(CHALLENGE, nonce, struct.pack('!I', bucket) + self.cookie(source, nonce, bucket), size=size)
            if len(p['body']) != 4:
                return None
            supplied = struct.unpack('!I', p['body'])[0]
            if supplied not in (bucket, bucket - 1) or not hmac.compare_digest(p['cookie'], self.cookie(source, nonce, supplied)):
                return None
            cached = self.opens.get((source, nonce))
            if cached and cached[1] >= now:
                return encode(OPENED if cached[0] in self.sessions else CLOSED, cached[0], size=size)
            if len(self.sessions) >= 32 or sum(s.source == source for s in self.sessions.values()) >= 4 or len(self.opens) >= 128:
                return encode(ERROR, nonce, size=size)
            try:
                backend = self.connector()
            except OSError:
                return encode(ERROR, nonce, size=size)
            sid = secrets.token_bytes(16)
            self.sessions[sid] = Session(source, backend, now)
            self.opens[(source, nonce)] = (sid, now + 30)
            return encode(OPENED, sid, size=size)
        if kind not in (EXCHANGE, CLOSED) or p['cookie'] != ZERO:
            return None
        session = self.sessions.get(nonce)
        if session is None or session.source != source:
            return encode(CLOSED, nonce, size=size)
        if kind == CLOSED:
            if p['flags'] or p['body'] or p['seq'] or p['ack']:
                return None
            session.close()
            del self.sessions[nonce]
            return encode(CLOSED, nonce, size=size)
        try:
            session.accept(p, now)
        except ValueError:
            return encode(ERROR, nonce, size=size)
        session.pump()
        return session.reply(nonce, p, size, now)


def packet(raw):
    # Linux raw IPv4 socket includes the IPv4 header; never trust its IHL/length.
    if len(raw) < 28 or raw[0] >> 4 != 4:
        return None
    ihl = (raw[0] & 15) * 4
    total = struct.unpack('!H', raw[2:4])[0]
    if ihl < 20 or total != len(raw) or raw[9] != 1 or struct.unpack('!H', raw[6:8])[0] & 0x3fff:
        return None
    icmp = raw[ihl:]
    if len(icmp) < 72 or icmp[:2] != b'\x08\0' or checksum(icmp) != 0:
        return None
    return socket.inet_ntoa(raw[12:16]), icmp[4:8], icmp[8:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--listen', required=True, help='Specific local IPv4, no port')
    args = parser.parse_args()
    address = ipaddress.IPv4Address(args.listen)
    if address.is_unspecified or address.is_multicast:
        parser.error('Specific IPv4 required')
    engine = Engine()
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as wire:
        wire.bind((str(address), 0))
        wire.settimeout(.05)
        while True:
            engine.tick()
            try:
                data, _ = wire.recvfrom(2048)
            except socket.timeout:
                continue
            parsed = packet(data)
            if not parsed:
                continue
            source, echo, payload = parsed
            response = engine.handle(payload, source)
            if response is None:
                continue
            reply = b'\0\0\0\0' + echo + response
            reply = reply[:2] + struct.pack('!H', checksum(reply)) + reply[4:]
            try:
                wire.sendto(reply, (source, 0))
            except OSError:
                pass


if __name__ == '__main__':
    main()
