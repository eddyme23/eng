import importlib.util
from pathlib import Path
import socket
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('dual_relay', Path(__file__).resolve().parents[1] / 'udpx-relay.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class DualListener(unittest.TestCase):
    def relay(self, limit=256):
        relay = r.Relay(('127.0.0.1', 0), ('127.0.0.1', 1194), r.X25519PrivateKey.generate(), max_sessions=limit, extra_ports=[0xEFFF])
        def cleanup():
            for sid in list(relay.sessions):
                relay.drop(sid)
            for listener in relay.listeners:
                listener.close()
            relay.selector.close()
        self.addCleanup(cleanup)
        return relay

    def hello(self):
        return b'\x13' + r.public(r.X25519PrivateKey.generate()) + r.public(r.X25519PrivateKey.generate())

    def test_same_remote_tuple_has_independent_sessions_and_shared_limit(self):
        relay = self.relay(limit=2)
        peer = ('127.0.0.1', 19991)
        hello = self.hello()
        relay.incoming(hello, peer, relay.listeners[0])
        relay.incoming(hello, peer, relay.listeners[1])
        self.assertEqual(len(relay.sessions), 2)
        self.assertEqual({s['ingress'] for s in relay.sessions.values()}, set(relay.listeners))
        before = set(relay.sessions)
        relay.incoming(hello, ('127.0.0.1', 19992), relay.listeners[1])
        self.assertEqual(set(relay.sessions), before)
        relay.incoming(hello, peer, relay.listeners[1])
        self.assertEqual(set(relay.sessions), before)

    def test_exact_startup_shapes_do_not_allocate_or_forward(self):
        relay = self.relay()
        peer = ('127.0.0.1', 19991)
        dns = bytearray(26)
        dns[2] = dns[5] = dns[23] = dns[25] = 1
        dns[12] = 8
        dns[13:21] = b'bing.com'
        stun = bytes.fromhex('000100002112a442') + bytes(range(12))
        for listener in relay.listeners:
            for first in (0, 0x10, 0x11, 0x13, 255):
                dns[0] = first
                for packet in (bytes(dns), stun):
                    self.assertTrue(r.startup_packet(packet))
                    relay.incoming(packet, peer, listener)
        self.assertFalse(relay.sessions)
        self.assertFalse(relay.rates)
        relay.incoming(self.hello(), peer, relay.listeners[1])
        session = next(iter(relay.sessions.values()))
        seen = session['seen']
        with patch.dict(session, socket=unittest.mock.Mock()) as unused:
            dns[0] = 0x10
            relay.incoming(bytes(dns), peer, relay.listeners[1])
            relay.incoming(stun, peer, relay.listeners[1])
            session['socket'].send.assert_not_called()
        self.assertEqual(session['seen'], seen)


if __name__ == '__main__':
    unittest.main()
