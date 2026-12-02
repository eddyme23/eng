import importlib.util
from pathlib import Path
import socket
import socketserver
import struct
import threading
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('eng_bhp2_lab', Path(__file__).with_name('server.py'))
wire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wire)
spec = importlib.util.spec_from_file_location('eng_bhp2_probe', Path(__file__).with_name('probe.py'))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
SID = bytes(range(16))
BANNER = b'SSH-2.0-eng-lab-backend\r\n'


def send(conn, mode, seq, clear=b'', sid=SID, value=None):
    encrypted = wire.crypt(clear, sid, mode, seq)
    conn.sendall(struct.pack('!B16sQI', mode, sid, seq, len(encrypted) if value is None else value) + encrypted)


def read(conn):
    status, length = struct.unpack('!BI', wire.exact(conn, 5))
    return status, wire.exact(conn, length)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        with self.server.lock:
            self.server.connections += 1
        self.request.sendall(BANNER)
        try:
            while True:
                data = self.request.recv(65536)
                if not data:
                    return
                with self.server.lock:
                    self.server.received.extend(data)
                self.request.sendall(data)
        except OSError:
            pass


class Backend(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False

    def __init__(self):
        self.lock = threading.Lock()
        self.connections = 0
        self.received = bytearray()
        super().__init__(('127.0.0.1', 0), Echo)


class WireTests(unittest.TestCase):
    def test_probe_slots_retire_but_committed_resume_state_keeps_grace(self):
        value = wire.Session.__new__(wire.Session)
        value.condition = threading.Condition()
        value.lanes = {}
        value.up_next = 0
        value.closed = False
        value.eof_at = None
        value.seen = time.monotonic() - 15
        self.assertTrue(value.expired(180))
        value.up_next = 1
        self.assertFalse(value.expired(180))

    def setUp(self):
        self.backend = Backend()
        self.backend_thread = threading.Thread(target=lambda:self.backend.serve_forever(poll_interval=.02),daemon=True)
        self.backend_thread.start()
        self.server = wire.LabServer(('127.0.0.1',0), self.backend.server_address)
        self.thread = threading.Thread(target=lambda:self.server.serve_forever(poll_interval=.02),daemon=True)
        self.thread.start()
        self.connections = []

    def tearDown(self):
        for conn in self.connections:
            conn.close()
        self.server.shutdown();self.server.server_close();self.thread.join()
        self.backend.shutdown();self.backend.server_close();self.backend_thread.join()

    def connect(self):
        conn = socket.create_connection(self.server.server_address,timeout=2)
        conn.settimeout(2)
        self.connections.append(conn)
        return conn

    def lane(self, role=2, lane=1, resume=False, sid=SID):
        conn = self.connect()
        send(conn,5,lane,b'BLN2\x02'+struct.pack('!BHI',role,int(resume),lane),sid)
        status,body=read(conn)
        self.assertEqual(0,status,body)
        clear=wire.crypt(body,sid,5,lane,True)
        self.assertEqual(18,len(clear))
        self.assertEqual(b'BOK2\x02',clear[:5])
        return conn,clear

    def batch(self,conn,seq,count=8,chunk=1399,sid=SID):
        send(conn,3,seq,struct.pack('!IH',chunk,count),sid)
        chunks=[]
        for offset in range(count):
            status,body=read(conn)
            self.assertEqual(2,status,body)
            length,=struct.unpack('!I',body[:4])
            self.assertEqual(length,len(body)-4)
            chunks.append(wire.crypt(body[4:],sid,3,seq+offset,True))
        return chunks

    def test_capabilities_have_exact_flags_without_opening_ssh(self):
        conn=self.connect();send(conn,0,0,b'BHP2\x02'+bytes(5))
        status,body=read(conn)
        self.assertEqual(0,status)
        self.assertEqual(b'BHP2\x02\0'+struct.pack('!II',7,128),wire.crypt(body,SID,0,0,True))
        self.assertEqual(0,self.backend.connections)

    def test_bhp1_calibration_still_supported(self):
        for mode,parameter in [(0,0),(1,32768),(2,1399),(3,8),(4,3)]:
            size=parameter if mode==1 else 10
            clear=b'BHP1\x01'+bytes([mode])+struct.pack('!I',parameter)+bytes((i*31)&255 for i in range(10,size))
            conn=self.connect();send(conn,0,0,clear)
            for _ in range(parameter if mode==4 else 1):
                status,body=read(conn)
                decoded=wire.crypt(body,SID,0,0,True)
                self.assertEqual(0,status)
                self.assertEqual(clear[:10],decoded[:10])
                self.assertEqual(parameter if mode==2 else 10,len(decoded))
        self.assertEqual(0,self.backend.connections)

    def test_lane_roles_session_resume_and_single_backend(self):
        down,first=self.lane()
        up,second=self.lane(role=1,lane=2,resume=True)
        self.assertEqual(0,first[5]);self.assertEqual(1,second[5])
        self.assertEqual(7,struct.unpack('!I',second[6:10])[0])
        self.assertEqual(1,self.backend.connections)
        send(down,1,0,b'invalid role')
        self.assertEqual(1,read(down)[0])

    def test_required_resume_never_creates_new_session(self):
        conn=self.connect();send(conn,5,1,b'BLN2\x02'+struct.pack('!BHI',1,1,1))
        status,body=read(conn)
        self.assertEqual(1,status);self.assertIn(b'session expired',body)
        self.assertEqual(0,self.backend.connections)

    def test_upload_gap_ack_and_replay_exactly_once(self):
        first,_=self.lane(role=1,lane=1)
        second,_=self.lane(role=1,lane=2,resume=True)
        send(second,1,1,b'B');self.assertEqual((0,b'\0'+bytes(8)),read(second))
        send(first,1,0,b'A');self.assertEqual((0,struct.pack('!BQ',1,1)),read(first))
        first.close()
        resumed,hello=self.lane(role=1,lane=1,resume=True)
        self.assertEqual(2,struct.unpack('!Q',hello[10:])[0])
        send(resumed,1,0,b'A');self.assertEqual((0,struct.pack('!BQ',1,1)),read(resumed))
        deadline=time.monotonic()+1
        while len(self.backend.received)<2 and time.monotonic()<deadline:time.sleep(.005)
        self.assertEqual(b'AB',self.backend.received)

    def test_download_replay_and_ack_loss_do_not_consume_new_bytes(self):
        down,_=self.lane();up,_=self.lane(role=1,lane=2,resume=True)
        original=self.batch(down,0)
        self.assertEqual(BANNER,b''.join(original))
        down.close();down,_=self.lane(lane=1,resume=True)
        self.assertEqual(original,self.batch(down,0))
        send(down,4,7);self.assertEqual((0,b''),read(down))
        send(up,1,0,b'new-data');self.assertEqual(0,read(up)[0])
        self.assertEqual([b'']*8,self.batch(down,0))
        deadline=time.monotonic()+1
        while not self.server.sessions[SID].buffer and time.monotonic()<deadline:time.sleep(.005)
        self.assertEqual(b'new-data',b''.join(self.batch(down,8)))

    def test_multiple_persistent_batches_and_ack(self):
        down,_=self.lane()
        for seq in (0,8,16):
            self.batch(down,seq)
            send(down,4,seq+7);self.assertEqual((0,b''),read(down))
        self.assertEqual(24,self.server.sessions[SID].down_next)
        self.assertEqual({},self.server.sessions[SID].cache)

    def test_future_download_lane_waits_for_preceding_range(self):
        first,_=self.lane(lane=1);second,_=self.lane(lane=2,resume=True)
        received=[]
        worker=threading.Thread(target=lambda:received.extend(self.batch(second,8)))
        worker.start();time.sleep(.02)
        self.assertEqual(BANNER,b''.join(self.batch(first,0)))
        worker.join(2);self.assertFalse(worker.is_alive())
        self.assertEqual([b'']*8,received)

    def test_bhp1_zero_open_upload_then_download(self):
        conn=self.connect();send(conn,1,0);self.assertEqual((0,b''),read(conn))
        conn=self.connect();send(conn,1,0,b'legacy')
        self.assertEqual((0,b''),read(conn))
        conn=self.connect();send(conn,2,0,value=65536)
        status,body=read(conn);self.assertEqual(2,status)
        clear=wire.crypt(body[4:],SID,2,0,True)
        self.assertTrue(clear.startswith(BANNER))
        self.assertEqual(1,self.server.sessions[SID].up_next)

    def test_session_identity_cannot_change_on_lane(self):
        conn,_=self.lane(role=1)
        send(conn,1,0,b'bad',bytes([99])*16)
        self.assertEqual(1,read(conn)[0])
        self.assertEqual(b'',self.backend.received)

    def test_invalid_hello_and_oversized_frame_do_not_allocate_session(self):
        for mode,payload,value in [(5,b'wrong',None),(0,b'',wire.MAX_PAYLOAD+1)]:
            conn=self.connect();send(conn,mode,0,payload,value=value)
            self.assertEqual(1,read(conn)[0])
        self.assertEqual({},self.server.sessions)

    def test_lane_replacement_does_not_release_new_owner(self):
        old,_=self.lane(lane=10)
        new,_=self.lane(lane=10,resume=True)
        old.close();time.sleep(.03)
        self.assertEqual(1,len(self.server.sessions[SID].lanes))
        self.assertEqual(BANNER,b''.join(self.batch(new,0)))

    def test_lane_and_session_limits(self):
        self.server.max_lanes=1;self.server.max_sessions=1
        self.lane(lane=1)
        conn=self.connect();send(conn,5,2,b'BLN2\x02'+struct.pack('!BHI',1,1,2))
        self.assertIn(b'lane limit',read(conn)[1])
        conn=self.connect();send(conn,5,3,b'BLN2\x02'+struct.pack('!BHI',1,0,3),bytes([98])*16)
        self.assertIn(b'session limit',read(conn)[1])

    def test_idle_expiry_rejects_resume(self):
        conn,_=self.lane()
        self.server.idle=.08;conn.close();time.sleep(.2)
        conn=self.connect();send(conn,5,1,b'BLN2\x02'+struct.pack('!BHI',1,1,1))
        self.assertIn(b'session expired',read(conn)[1])

    def test_ack_cannot_discard_unassigned_data(self):
        conn,_=self.lane()
        send(conn,4,999);self.assertEqual(1,read(conn)[0])
        self.assertEqual(-1,self.server.sessions[SID].ack)

    def test_download_and_upload_bounds(self):
        conn,_=self.lane(role=1)
        send(conn,1,wire.WINDOW,b'bad');self.assertEqual(1,read(conn)[0])
        conn,_=self.lane(lane=2,resume=True)
        send(conn,3,0,struct.pack('!IH',wire.MAX_PAYLOAD,256))
        self.assertEqual(1,read(conn)[0])

    def test_binary_full_duplex_stream_integrity(self):
        down,_=self.lane();up,_=self.lane(role=1,lane=2,resume=True)
        self.assertEqual(BANNER,b''.join(self.batch(down,0)))
        send(down,4,7);read(down)
        payload=bytes(range(256))*1024
        for sequence,start in enumerate(range(0,len(payload),32768)):
            send(up,1,sequence,payload[start:start+32768]);self.assertEqual(0,read(up)[0])
        received=bytearray();sequence=8;deadline=time.monotonic()+5
        while len(received)<len(payload) and time.monotonic()<deadline:
            received.extend(b''.join(self.batch(down,sequence)))
            send(down,4,sequence+7);self.assertEqual(0,read(down)[0]);sequence+=8
            time.sleep(.001)
        self.assertEqual(payload,received)
        self.assertEqual(payload,self.backend.received)

    def test_non_loopback_endpoint_is_rejected(self):
        with self.assertRaises(Exception):wire.endpoint('0.0.0.0:19090')

    def test_separate_probe_requires_v2_and_checks_persistence(self):
        self.assertEqual(7,probe.check_capability(self.server.server_address)['features'])
        self.assertTrue(probe.check_persistence(self.server.server_address)['sameSessionResume'])

    def test_explicit_probe_rejects_legacy_or_incomplete_capability(self):
        for clear in (b'BHP1\x01'+bytes(9),b'BHP2\x02\0'+struct.pack('!II',3,128)):
            with patch.object(probe,'response',side_effect=lambda conn:(0,probe.mask(clear,bytes(16),0,0,True))),patch.object(probe.secrets,'token_bytes',return_value=bytes(16)):
                with self.assertRaises(ValueError):probe.check_capability(self.server.server_address)

    def test_partial_backend_write_expires_session_instead_of_replay(self):
        conn,_=self.lane(role=1)
        session=self.server.sessions[SID]
        original=session.target
        class Partial:
            def recv(self,n):return original.recv(n)
            def sendall(self,data):
                original.sendall(data[:3]);raise OSError('injected partial write')
            def shutdown(self,*args):return original.shutdown(*args)
            def close(self):return original.close()
        session.target=Partial()
        send(conn,1,0,b'partial-payload')
        try:read(conn)
        except (OSError,EOFError):pass
        self.assertTrue(session.closed)
        with self.assertRaises(ValueError):session.upload(0,b'partial-payload')


if __name__=='__main__':unittest.main()
