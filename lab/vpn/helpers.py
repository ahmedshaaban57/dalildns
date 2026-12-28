#!/usr/bin/env python3
"""Servers for lab/vpn-lab.sh (standard library only).

  helpers.py sites CERTDIR IP=NAME...   HTTPS on IP:443 with NAME's certificate
  helpers.py relay IP UPSTREAM DELAY    DNS relay that answers after DELAY seconds
  helpers.py late IP UPSTREAM DELAY     the same, but only "not found" is late
  helpers.py own IP NAME=ADDR...        knows its own names, SERVFAIL for others
"""
import pathlib
import socket
import socketserver
import ssl
import sys
import threading
import time


class Quiet(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # the client closes right after it has seen the certificate


def sites(certs, pairs):
    for pair in pairs:
        ip, name = pair.split("=")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pathlib.Path(certs, name + ".pem"), pathlib.Path(certs, name + ".key"))

        class Handler(socketserver.BaseRequestHandler):
            context = ctx

            def handle(self):
                with self.context.wrap_socket(self.request, server_side=True) as s:
                    s.recv(1)

        threading.Thread(target=Quiet((ip, 443), Handler).serve_forever).start()


def serve(ip, handler):
    socketserver.ThreadingUDPServer.daemon_threads = True
    socketserver.ThreadingUDPServer((ip, 53), handler).serve_forever()


def own(ip, pairs):
    names = dict(p.split("=") for p in pairs)

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            query, sock = self.request
            labels, i = [], 12
            while query[i]:
                labels.append(query[i + 1:i + 1 + query[i]].decode().lower())
                i += 1 + query[i]
            addr = names.get(".".join(labels))
            head = query[:2] + (b"\x85\x80\0\1\0\1" if addr else b"\x81\x82\0\1\0\0") + b"\0\0\0\0"
            answer = b"\xc0\x0c\0\1\0\1\0\0\2\x58\0\4" + socket.inet_aton(addr) if addr else b""
            sock.sendto(head + query[12:i + 5] + answer, self.client_address)

    serve(ip, UDP)


def relay(ip, upstream, delay, only_missing=False):
    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            query, sock = self.request
            if not only_missing:
                time.sleep(delay)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                up.settimeout(5)
                up.sendto(query, (upstream, 53))
                reply = up.recv(65535)
                if only_missing and reply[3] & 15 == 3:
                    time.sleep(delay)
                sock.sendto(reply, self.client_address)

    serve(ip, UDP)


if sys.argv[1] == "sites":
    sites(sys.argv[2], sys.argv[3:])
elif sys.argv[1] == "own":
    own(sys.argv[2], sys.argv[3:])
else:
    relay(sys.argv[2], sys.argv[3], float(sys.argv[4]), sys.argv[1] == "late")
