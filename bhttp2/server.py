#!/usr/bin/env python3
"""Bounded private BHP2 backend; forwards encrypted SSH bytes to existing OpenSSH.

Independent lab implementation of the application's framing. Does not import
the reference server or implement SSH authentication. Public ports belong to the
separate transparent frontend, not this private backend.
"""
import argparse
import hashlib
import ipaddress
import socket
import socketserver
import struct
import threading
import time

MAX_PAYLOAD = 524288
WINDOW = 4096
BUFFER_LIMIT = 1024 * 1024


def crypt(data, sid, mode, sequence, response=False):
    seed = sid + bytes([mode]) + struct.pack('!Q', sequence) + bytes([bool(response)])
    output = bytearray(len(data))
    for offset in range(0, len(data), 32):
        mask = hashlib.sha256(seed + struct.pack('!I', offset // 32)).digest()
        for index, value in enumerate(data[offset:offset + 32]):
            output[offset + index] = value ^ mask[index]
    return bytes(output)


def exact(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError('connection closed')
        data.extend(chunk)
    return bytes(data)


def frame(conn):
    mode, sid, sequence, value = struct.unpack('!B16sQI', exact(conn, 29))
    if mode > 5 or value > MAX_PAYLOAD:
        raise ValueError('invalid request header')
    # Mode 2's value is a size hint; ACK has no body.
    if mode == 4 and value:
        raise ValueError('ACK must have no payload')
    data = exact(conn, value) if mode not in (2, 4) else b''
    return mode, sid, sequence, value, data


def response(conn, status, data=b''):
    conn.sendall(struct.pack('!BI', status, len(data)) + data)


class Session:
    def __init__(self, target):
        self.condition = threading.Condition()
        self.upload_lock = threading.Lock()
        self.download_lock = threading.Lock()
        self.pending, self.cache, self.lanes = {}, {}, {}
        self.up_next = self.down_next = 0
        self.ack = -1
        self.pending_bytes = self.cache_bytes = 0
        self.buffer = bytearray()
        self.closed = False
        self.eof_at = None
        self.seen = time.monotonic()
        self.target = socket.create_connection(target, timeout=2)
        self.target.settimeout(1)
        self.reader = threading.Thread(target=self.read_target, daemon=True)
        self.reader.start()

    def read_target(self):
        while True:
            with self.condition:
                self.condition.wait_for(lambda: self.closed or len(self.buffer) + self.cache_bytes < BUFFER_LIMIT)
                if self.closed:
                    return
                available = min(32768, BUFFER_LIMIT - len(self.buffer) - self.cache_bytes)
            try:
                data = self.target.recv(available)
            except socket.timeout:
                continue
            except OSError:
                data = b''
            with self.condition:
                if not data:
                    self.eof_at = time.monotonic()
                    self.condition.notify_all()
                    return
                self.buffer.extend(data)
                self.condition.notify_all()

    def expired(self, idle):
        with self.condition:
            # Capability-persistence probes close all lanes without SSH uploads;
            # retire their unauthenticated backend promptly instead of filling
            # the session cap after repeated health checks. Real resume state
            # with committed uploads retains the full idle grace.
            grace = min(idle, 10) if not self.lanes and self.up_next == 0 else idle
            return self.closed or time.monotonic() - self.seen > grace or (self.eof_at is not None and time.monotonic() - self.eof_at > 5)

    def touch(self):
        with self.condition:
            self.seen = time.monotonic()

    def attach(self, lane_id, conn, maximum):
        with self.condition:
            if self.closed:
                raise ValueError('session expired')
            old = self.lanes.get(lane_id)
            if old is None and len(self.lanes) >= maximum:
                raise ValueError('lane limit reached')
            self.lanes[lane_id] = conn
        if old is not None and old is not conn:
            try:
                old.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            old.close()

    def detach(self, lane_id, conn):
        with self.condition:
            if self.lanes.get(lane_id) is conn:
                del self.lanes[lane_id]

    def upload(self, sequence, data):
        with self.upload_lock:
            if self.closed:
                raise ValueError('session expired')
            if sequence >= self.up_next + WINDOW:
                raise ValueError('upload sequence outside window')
            if sequence >= self.up_next:
                prior = self.pending.get(sequence)
                if prior is not None and prior != data:
                    raise ValueError('conflicting upload replay')
                if prior is None:
                    if self.pending_bytes + len(data) > BUFFER_LIMIT:
                        raise ValueError('upload buffer limit reached')
                    self.pending[sequence] = data
                    self.pending_bytes += len(data)
                while self.up_next in self.pending:
                    chunk = self.pending[self.up_next]
                    try:
                        self.target.sendall(chunk)
                    except OSError:
                        # A partial write is ambiguous. Kill the session rather
                        # than replay bytes into an existing SSH stream.
                        self.close()
                        raise ValueError('SSH target write failed; session expired')
                    del self.pending[self.up_next]
                    self.pending_bytes -= len(chunk)
                    self.up_next += 1
            return struct.pack('!BQ', int(self.up_next > 0), max(0, self.up_next - 1))

    def committed_next(self):
        with self.upload_lock:
            return self.up_next

    def download(self, sequence, count, limit):
        if not 1 <= count <= 256 or not 1 <= limit <= MAX_PAYLOAD - 4 or count * limit > BUFFER_LIMIT:
            raise ValueError('download bounds exceeded')
        # Wait for earlier lane ranges without holding the assignment lock.
        deadline = time.monotonic() + 8
        while True:
            with self.download_lock:
                with self.condition:
                    if self.closed:
                        raise ValueError('session expired')
                    if sequence < self.down_next:
                        if sequence + count > self.down_next:
                            raise ValueError('overlapping download range')
                        return [self.cache.get(number, b'') for number in range(sequence, sequence + count)]
                    if sequence == self.down_next:
                        if self.down_next - (self.ack + 1) + count > WINDOW:
                            raise ValueError('unacknowledged download window exceeded')
                        # Preserve the first server bytes; an early empty poll
                        # must not permanently lose the SSH banner.
                        if sequence == 0:
                            self.condition.wait_for(lambda: self.buffer or self.eof_at is not None or self.closed, timeout=5)
                            if not self.buffer:
                                raise ValueError('SSH banner unavailable')
                        chunks = []
                        for number in range(sequence, sequence + count):
                            chunk = bytes(self.buffer[:limit])
                            del self.buffer[:len(chunk)]
                            self.cache[number] = chunk
                            self.cache_bytes += len(chunk)
                            chunks.append(chunk)
                        self.down_next += count
                        self.condition.notify_all()
                        return chunks
                    if sequence - self.down_next > WINDOW:
                        raise ValueError('download sequence outside window')
            with self.condition:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError('missing preceding download range')
                self.condition.wait(timeout=min(.05, remaining))

    def acknowledge(self, sequence):
        with self.download_lock, self.condition:
            if sequence >= self.down_next:
                raise ValueError('ACK exceeds assigned range')
            if sequence > self.ack:
                self.ack = sequence
                for number in list(self.cache):
                    if number <= sequence:
                        self.cache_bytes -= len(self.cache.pop(number))
                self.condition.notify_all()

    def close(self):
        with self.condition:
            if self.closed:
                return
            self.closed = True
            lanes = list(self.lanes.values())
            self.condition.notify_all()
        for conn in [self.target, *lanes]:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()


class LabServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def __init__(self, address, target, idle=120, max_sessions=32, max_sockets=128, max_lanes=128, v2_only=False):
        self.v2_only = v2_only
        self.target, self.idle = target, idle
        self.max_sessions, self.max_lanes = max_sessions, max_lanes
        self.sessions, self.lock = {}, threading.Lock()
        self.slots = threading.BoundedSemaphore(max_sockets)
        self.stop_event = threading.Event()
        super().__init__(address, Handler)
        self.cleaner = threading.Thread(target=self.clean, daemon=True)
        self.cleaner.start()

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def session(self, sid, resume=False):
        with self.lock:
            current = self.sessions.get(sid)
            if current and current.expired(self.idle):
                current.close()
                del self.sessions[sid]
                current = None
            if current is None:
                if resume:
                    raise ValueError('BHTTP v2 session expired')
                if len(self.sessions) >= self.max_sessions:
                    raise ValueError('session limit reached')
                current = Session(self.target)
                self.sessions[sid] = current
                resumed = False
            else:
                resumed = True
            current.touch()
            return current, resumed

    def clean(self):
        while not self.stop_event.wait(min(.25, self.idle / 2)):
            with self.lock:
                for sid, session in list(self.sessions.items()):
                    if session.expired(self.idle):
                        session.close()
                        del self.sessions[sid]

    def server_close(self):
        self.stop_event.set()
        with self.lock:
            for session in self.sessions.values():
                session.close()
            self.sessions.clear()
        self.cleaner.join(timeout=2)
        super().server_close()


class Handler(socketserver.BaseRequestHandler):
    def probe(self, sid, sequence, payload):
        clear = crypt(payload, sid, 0, sequence)
        if len(clear) == 10 and clear[:5] == b'BHP2\x02':
            response(self.request, 0, crypt(b'BHP2\x02\0' + struct.pack('!II', 7, self.server.max_lanes), sid, 0, sequence, True))
            return
        if len(clear) < 10 or clear[:5] != b'BHP1\x01' or clear[5] > 4:
            raise ValueError('unsupported capability probe')
        mode, parameter = clear[5], struct.unpack('!I', clear[6:10])[0]
        expected = max(10, parameter) if mode == 1 else 10
        if len(clear) != expected or clear[10:] != bytes((index * 31) & 255 for index in range(10, expected)):
            raise ValueError('invalid calibration probe')
        length = max(10, parameter) if mode == 2 else 10
        if length > MAX_PAYLOAD:
            raise ValueError('probe size exceeded')
        result = clear[:10] + bytes((index * 31) & 255 for index in range(10, length))
        for _ in range(min(256, max(1, parameter)) if mode == 4 else 1):
            response(self.request, 0, crypt(result, sid, 0, sequence, True))

    def handle(self):
        conn = self.request
        conn.settimeout(180)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        bound_sid = None
        session = None
        lane_id = None
        role = None
        try:
            while True:
                mode, sid, sequence, value, payload = frame(conn)
                if bound_sid is not None and sid != bound_sid:
                    raise ValueError('lane session cannot change')
                if mode == 0:
                    if session:
                        raise ValueError('probe after lane attachment')
                    self.probe(sid, sequence, payload)
                    return
                if mode == 5:
                    if session:
                        raise ValueError('lane already attached')
                    hello = crypt(payload, sid, 5, sequence)
                    if len(hello) != 12 or hello[:5] != b'BLN2\x02':
                        raise ValueError('invalid lane hello')
                    role, flags, lane_id = struct.unpack('!BHI', hello[5:])
                    if role not in (1, 2, 3) or flags not in (0, 1) or sequence != lane_id:
                        raise ValueError('invalid lane role, flags or identifier')
                    session, resumed = self.server.session(sid, bool(flags & 1))
                    session.attach(lane_id, conn, self.server.max_lanes)
                    bound_sid = sid
                    reply = b'BOK2\x02' + bytes([resumed]) + struct.pack('!IQ', 7, session.committed_next())
                    response(conn, 0, crypt(reply, sid, 5, sequence, True))
                    continue
                if role == 1 and mode != 1 or role == 2 and mode not in (2, 3, 4):
                    raise ValueError('operation not permitted on this lane')
                if session is None:
                    if self.server.v2_only:
                        raise ValueError('BHP2 lane hello required')
                    session, _ = self.server.session(sid)
                session.touch()
                if mode == 1:
                    if sequence == 0 and not payload:
                        response(conn, 0)
                    else:
                        ack = session.upload(sequence, crypt(payload, sid, 1, sequence))
                        response(conn, 0, ack if role is not None else b'')
                elif mode in (2, 3):
                    if mode == 2:
                        count, limit = 1, max(1, value or 65536)
                    else:
                        clear = crypt(payload, sid, 3, sequence)
                        if len(clear) != 6:
                            raise ValueError('invalid batch request')
                        limit, count = struct.unpack('!IH', clear)
                    for offset, chunk in enumerate(session.download(sequence, count, limit)):
                        response(conn, 2, struct.pack('!I', len(chunk)) + crypt(chunk, sid, mode, sequence + offset, True))
                elif mode == 4:
                    session.acknowledge(sequence)
                    response(conn, 0)
                else:
                    raise ValueError('unsupported operation')
                if role is None:
                    return  # BHP1 remains one operation per connection.
        except (ValueError, OSError, EOFError) as exc:
            try:
                response(conn, 1, str(exc).encode()[:200])
            except OSError:
                pass
        finally:
            if session is not None and lane_id is not None:
                session.detach(lane_id, conn)


def endpoint(value):
    host, port = value.rsplit(':', 1)
    address = ipaddress.ip_address(host)
    if address.version != 4 or not address.is_loopback or not 0 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError('lab endpoints must use loopback IP addresses')
    return host, int(port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--listen', type=endpoint, default=('127.0.0.1', 19092))
    parser.add_argument('--ssh-target', type=endpoint, default=('127.0.0.1', 22))
    args = parser.parse_args()
    with LabServer(args.listen, args.ssh_target, idle=180, max_sessions=32, max_sockets=64, max_lanes=24, v2_only=True) as server:
        print('ENG BHP2 private backend on %s:%s -> OpenSSH %s:%s' % (*server.server_address, *args.ssh_target), flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
