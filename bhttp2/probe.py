#!/usr/bin/env python3
"""Explicit BHP2 read-only probe. Unsupported v2 is an error, never v1 fallback."""
import argparse
import hashlib
import json
import secrets
import socket
import struct
import time


def mask(data, sid, mode, seq, reply=False):
    seed = sid + bytes([mode]) + struct.pack('!Q', seq) + bytes([reply])
    result = bytearray()
    for index in range(0,len(data),32):
        key=hashlib.sha256(seed+struct.pack('!I',index//32)).digest()
        result.extend(a^b for a,b in zip(data[index:index+32],key))
    return bytes(result)


def read_exact(conn,n):
    data=bytearray()
    while len(data)<n:
        value=conn.recv(n-len(data))
        if not value:raise ValueError('BHP2 unsupported or truncated response')
        data.extend(value)
    return bytes(data)


def send(conn,sid,mode,seq,clear=b''):
    body=mask(clear,sid,mode,seq)
    conn.sendall(struct.pack('!B16sQI',mode,sid,seq,len(body))+body)


def response(conn):
    status,size=struct.unpack('!BI',read_exact(conn,5))
    if size>524288:raise ValueError('BHP2 invalid response size')
    body=read_exact(conn,size)
    if status==1:raise ValueError('BHP2 rejected: '+body[:150].decode(errors='replace'))
    return status,body


def check_capability(address, required_lanes=6):
    sid=secrets.token_bytes(16)
    with socket.create_connection(address,timeout=5) as conn:
        send(conn,sid,0,0,b'BHP2\x02'+bytes(5))
        status,body=response(conn)
    clear=mask(body,sid,0,0,True)
    if status!=0 or len(clear)!=14 or clear[:5]!=b'BHP2\x02':
        raise ValueError('BHP2 unsupported; no BHP1 fallback was attempted')
    flags,maximum=struct.unpack('!II',clear[6:])
    if flags&7!=7 or maximum<required_lanes:
        raise ValueError('BHP2 missing lane/resume/ACK features or insufficient lane capacity')
    return {'version':2,'features':flags,'maxLanes':maximum}


class SSHBannerUnavailable(ValueError):
    """The transport worked but its SSH backend did not provide a banner."""


def check_persistence(address):
    try:
        return check_persistence_once(address)
    except SSHBannerUnavailable:
        # OpenSSH can temporarily penalize loopback connections after
        # pre-authentication probes during installation. A fresh session
        # after the default penalty interval avoids a spurious rollback.
        time.sleep(16)
        return check_persistence_once(address)


def check_persistence_once(address):
    sid=secrets.token_bytes(16);lane=0x1ffff
    with socket.create_connection(address,timeout=8) as conn:
        send(conn,sid,5,lane,b'BLN2\x02'+struct.pack('!BHI',2,0,lane))
        status,body=response(conn);hello=mask(body,sid,5,lane,True)
        if status!=0 or len(hello)!=18 or hello[:5]!=b'BOK2\x02' or struct.unpack('!I',hello[6:10])[0]&7!=7:
            raise ValueError('BHP2 invalid lane response')
        banner=bytearray()
        for sequence in (0,8,16):
            send(conn,sid,3,sequence,struct.pack('!IH',1399,8))
            for offset in range(8):
                status,body=response(conn)
                if status!=2 or len(body)<4 or struct.unpack('!I',body[:4])[0]!=len(body)-4:
                    raise ValueError('BHP2 invalid download frame')
                banner.extend(mask(body[4:],sid,3,sequence+offset,True))
            send(conn,sid,4,sequence+7)
            if response(conn)!=(0,b''):raise ValueError('BHP2 ACK rejected')
        if not banner.startswith(b'SSH-'):
            raise SSHBannerUnavailable('BHP2 persistence worked but raw SSH banner was not established')
    with socket.create_connection(address,timeout=5) as conn:
        send(conn,sid,5,lane,b'BLN2\x02'+struct.pack('!BHI',2,1,lane))
        status,body=response(conn);hello=mask(body,sid,5,lane,True)
        if status!=0 or len(hello)!=18 or hello[:6]!=b'BOK2\x02\x01':
            raise ValueError('BHP2 same-session resume failed')
    return {'persistentBatches':3,'sameSessionResume':True,'rawSSHBanner':True,
            'passwordLogin':'not tested','certificateLogin':'not tested','browsing':'not tested'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host',default='127.0.0.1')
    parser.add_argument('--port',type=int,default=90)
    parser.add_argument('--persistent',action='store_true')
    args=parser.parse_args()
    if args.host!='127.0.0.1':parser.error('Local health probe is limited to loopback')
    result=check_capability((args.host,args.port))
    if args.persistent:result.update(check_persistence((args.host,args.port)))
    print(json.dumps(result,indent=2))


if __name__=='__main__':main()
