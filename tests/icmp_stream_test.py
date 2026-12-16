import importlib.util
from pathlib import Path
import socket
import struct
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('eic', Path(__file__).resolve().parents[1] / 'icmp-stream.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Carrier(unittest.TestCase):
    def setUp(self):
        self.peers = []
        self.now = 1.
        def connect():
            a, b = socket.socketpair()
            a.setblocking(False)
            b.settimeout(1)
            self.peers.append(b)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            return a
        self.engine = m.Engine(connect, clock=lambda: self.now, wall=lambda: 300.)
        self.source = '192.0.2.1'

    def request(self, kind, sid, **kwargs):
        return m.encode(kind, sid, role=0, **kwargs)

    def open(self, nonce=b'a' * 16, source=None):
        source = source or self.source
        challenge = m.decode(self.engine.handle(self.request(m.HELLO, nonce), source), 1)
        request = self.request(m.OPEN, nonce, body=challenge['body'][:4], cookie=challenge['body'][4:])
        response = m.decode(self.engine.handle(request, source), 1)
        return response['sid'], request

    def test_cookie_reflection_and_allocation(self):
        hello = self.request(m.HELLO, b'a' * 16)
        challenge = self.engine.handle(hello, self.source)
        self.assertLessEqual(len(challenge), len(hello))
        self.assertEqual(len(self.peers), 0)
        self.assertIsNone(self.engine.handle(challenge, self.source))
        self.assertIsNone(self.engine.handle(self.request(m.OPEN, b'a' * 16, body=bytes(4)), self.source))
        self.assertEqual(len(self.peers), 0)
        sid, request = self.open()
        self.assertEqual(m.decode(self.engine.handle(request, self.source), 1)['sid'], sid)
        self.assertEqual(len(self.peers), 1)
        self.assertIsNone(self.engine.handle(request, '192.0.2.2'))
        self.engine.handle(self.request(m.CLOSED, sid), self.source)
        self.assertEqual(m.decode(self.engine.handle(request, self.source), 1)['kind'], m.CLOSED)
        self.assertEqual(len(self.peers), 1)  # Replay must not recreate SSH socket.

    def test_order_replay_ack_and_half_close(self):
        sid, _ = self.open()
        def exchange(**kwargs):
            return m.decode(self.engine.handle(self.request(m.EXCHANGE, sid, **kwargs), self.source), 1)
        self.assertEqual(exchange(seq=3, body=b'def')['ack'], 0)
        self.assertEqual(exchange(seq=0, body=b'abc')['ack'], 6)
        self.assertEqual(self.peers[0].recv(6), b'abcdef')
        exchange(seq=0, body=b'abc')
        before = self.engine.sessions[sid].rx
        self.assertEqual(exchange(seq=6, body=b'BAD', ack=999)['kind'], m.ERROR)
        self.assertEqual(self.engine.sessions[sid].rx, before)
        response = exchange(seq=6, flags=m.FIN)
        self.assertEqual(response['ack'], 7)
        self.assertTrue(response['flags'] & m.FIN_ACK)
        self.assertEqual(self.peers[0].recv(1), b'')
        self.peers[0].sendall(b'response')
        self.peers[0].shutdown(socket.SHUT_WR)
        self.engine.tick()
        response = exchange(seq=7)
        self.assertEqual(response['body'], b'response')
        self.assertEqual(response['seq'], 0)
        first_flags = response['flags']
        self.engine.tick()
        response = exchange(seq=7)
        self.assertEqual(response['body'], b'')
        self.assertEqual(response['seq'], 8)
        self.assertTrue((response['flags'] | first_flags) & m.FIN)
        response = exchange(seq=7, ack=9, flags=m.FIN_ACK)
        self.assertEqual(response['body'], b'')
        # A delayed request can carry an old cumulative ACK: never release twice
        # or terminate an otherwise valid session merely because packets reorder.
        self.assertEqual(exchange(seq=7, ack=0)['kind'], m.EXCHANGE)

    def test_limits_and_source_binding(self):
        for n in range(4):
            self.open(bytes([n]) * 16)
        sid, _ = self.open(b'x' * 16)
        self.assertEqual(len(self.peers), 4)
        real = next(iter(self.engine.sessions))
        response = m.decode(self.engine.handle(self.request(m.EXCHANGE, real), '192.0.2.2'), 1)
        self.assertEqual(response['kind'], m.CLOSED)
        self.assertEqual(len(self.engine.sessions), 4)
        self.now += 121
        self.engine.tick()
        self.assertFalse(self.engine.sessions)

    def test_conflicts_bounds_and_no_unsolicited(self):
        sid, _ = self.open()
        send = lambda **kw: m.decode(self.engine.handle(self.request(m.EXCHANGE, sid, **kw), self.source), 1)
        send(seq=5, body=b'abc')
        self.assertEqual(send(seq=5, body=b'BAD')['kind'], m.ERROR)
        self.assertEqual(send(seq=32768, body=b'a')['kind'], m.ERROR)
        self.assertLessEqual(len(self.engine.sessions[sid].pending), 32768)
        self.assertEqual(len(self.engine.sessions[sid].write), 0)
        self.peers[0].sendall(b'x' * 100)
        self.engine.tick()  # Only buffers data; no raw socket/emit callback exists.
        response = self.engine.handle(self.request(m.EXCHANGE, sid, size=64), self.source)
        self.assertEqual(len(response), 64)
        self.assertEqual(m.decode(response, 1)['body'], b'')

    def test_ipv4_checksum_and_kernel_reply_filter(self):
        body = self.request(m.HELLO, b'a' * 16)
        icmp = b'\x08\0\0\0\x12\x34\x56\x78' + body
        icmp = icmp[:2] + struct.pack('!H', m.checksum(icmp)) + icmp[4:]
        ip = bytearray(20)
        ip[0] = 0x45
        ip[2:4] = struct.pack('!H', 20 + len(icmp))
        ip[9] = 1
        ip[12:16] = socket.inet_aton(self.source)
        self.assertEqual(m.packet(bytes(ip) + icmp)[1], b'\x12\x34\x56\x78')
        self.assertIsNone(m.packet(bytes(ip) + b'\0' + icmp[1:]))
        self.assertIsNone(m.packet(bytes(ip) + icmp[:-1] + b'\x01'))

    def test_post_write_read_recheck_is_nonblocking(self):
        class Backend:
            def send(self, data):
                self.sent = bytes(data)
                return len(data)
            def recv(self, count):
                return b'immediate reply'
        backend = Backend()
        session = m.Session(self.source, backend, self.now)
        session.write.extend(b'upload')
        # Backend becomes readable after the initial readiness snapshot.
        with patch.object(m.select, 'select', side_effect=[([], [backend], []), ([backend], [], [])]) as ready:
            session.pump()
        self.assertEqual(backend.sent, b'upload')
        self.assertEqual(session.tx, b'immediate reply')
        self.assertTrue(all(call.args[-1] == 0 for call in ready.call_args_list))

    def test_downstream_pipeline_window_and_oldest_rto(self):
        sid, _ = self.open()
        session = self.engine.sessions[sid]
        session.tx.extend(bytes(range(256)) * 256)
        request = m.decode(self.request(m.EXCHANGE, sid))
        replies = [m.decode(session.reply(sid, request, 1024, self.now), 1) for _ in range(4)]
        self.assertEqual([p['seq'] for p in replies], [0, 960, 1920, 2880])
        self.assertTrue(all(len(p['body']) == 960 for p in replies))
        self.now += 1.01
        retry = m.decode(session.reply(sid, request, 1024, self.now), 1)
        self.assertEqual(retry['seq'], 0)
        self.assertEqual(session.rto, 2.)
        # A cumulative ACK frees retained data. Retransmitted bytes do not
        # contribute an ambiguous RTT sample (Karn).
        request['ack'] = 3840
        session.accept(request, self.now + .1)
        self.assertEqual(session.tx_base, 3840)
        self.assertIsNone(session.srtt)
        self.assertTrue(.5 <= session.rto <= 5.)
        # Outstanding bytes never exceed advertised credit or32KiB.
        request['ack'] = 3840
        request['credit'] = 1000
        first = m.decode(session.reply(sid, request, 1024, self.now + .2), 1)
        second = m.decode(session.reply(sid, request, 1024, self.now + .2), 1)
        third = m.decode(session.reply(sid, request, 1024, self.now + .2), 1)
        self.assertEqual([len(p['body']) for p in (first, second, third)], [960, 40, 0])
        self.assertLessEqual(session.tx_sent - session.tx_base, 1000)

    def test_fin_consumes_window_credit(self):
        sid, _ = self.open()
        session = self.engine.sessions[sid]
        session.tx.extend(b'ab')
        session.tx_eof = True
        request = m.decode(self.request(m.EXCHANGE, sid, credit=2))
        response = m.decode(session.reply(sid, request, 1024, self.now), 1)
        self.assertEqual(response['body'], b'ab')
        self.assertFalse(response['flags'] & m.FIN)
        request['ack'] = 2
        session.accept(request, self.now + .1)
        response = m.decode(session.reply(sid, request, 1024, self.now + .1), 1)
        self.assertEqual(response['seq'], 2)
        self.assertTrue(response['flags'] & m.FIN)

    def test_32_sessions_all_pumped_without_waiting(self):
        sessions = []
        peers = []
        for index in range(32):
            a, b = socket.socketpair()
            a.setblocking(False)
            b.settimeout(1)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            sessions.append(m.Session('192.0.2.' + str(index // 4 + 1), a, self.now))
            peers.append(b)
        self.engine.sessions = {index.to_bytes(16, 'big'): session for index, session in enumerate(sessions)}
        for index, peer in enumerate(peers):
            peer.sendall(bytes([index]))
        original = m.select.select
        with patch.object(m.select, 'select', wraps=original) as ready:
            self.engine.tick()
        self.assertTrue(all(session.tx == bytes([index]) for index, session in enumerate(sessions)))
        self.assertTrue(all(call.args[-1] == 0 for call in ready.call_args_list))


if __name__ == '__main__':
    unittest.main()
