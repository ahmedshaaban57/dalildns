#!/usr/bin/env python3
"""Tiny DNS upstream for lab/verdicts-lab.sh (loopback only, standard library).

Names in RECORDS are answered at once. Every other name gets NXDOMAIN, but
only after DELAY seconds: a source that is slow with missing names.
  slow_upstream.py IP DELAY
"""
import socket
import socketserver
import struct
import sys
import time

IP, DELAY = sys.argv[1], float(sys.argv[2])
ADDRS = {"www.corp.example": ("151.101.1.140", "2a04:4e42::396"),
         "ads.corp.example": ("151.101.65.140", "2a04:4e42:200::396"),
         "v4.corp.example": ("151.101.1.141", None)}
SOA = (b"\x02ns\xc0\x0c" + b"\x05admin\xc0\x0c" + struct.pack(">IIIII", 1, 3600, 600, 86400, 60))


def reply(q):
    labels, i = [], 12
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode().lower())
        i += 1 + q[i]
    end = i + 5
    qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
    name, rr = ".".join(labels), {1: 0, 28: 1}
    flags = 0x8180
    if name in ADDRS and qtype in rr and ADDRS[name][rr[qtype]]:
        fam = socket.AF_INET if qtype == 1 else socket.AF_INET6
        data = socket.inet_pton(fam, ADDRS[name][rr[qtype]])
        return struct.pack(">HHHHHH", *struct.unpack(">H", q[:2]), flags, 1, 1, 0, 0) + q[12:end] + \
            b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(data)) + data
    if name not in ADDRS and name.endswith("corp.example") and name != "corp.example":
        time.sleep(DELAY)
        flags |= 3
    # The authority record's owner is the zone: the last two labels.
    zone = 12 + sum(1 + len(x) for x in labels[:-2])
    soa = SOA.replace(b"\xc0\x0c", struct.pack(">H", 0xC000 | zone))
    return struct.pack(">HHHHHH", *struct.unpack(">H", q[:2]), flags, 1, 0, 1, 0) + q[12:end] + \
        struct.pack(">H", 0xC000 | zone) + struct.pack(">HHIH", 6, 1, 60, len(soa)) + soa


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(reply(data), self.client_address)


class Server(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


Server((IP, 53), UDP).serve_forever()
