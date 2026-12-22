#!/usr/bin/env python3
"""Bind UDP and TCP port 53 on one loopback address and never answer.

Used by lab/resolvers-lab.sh to model an upstream that has gone silent (a
dead host or a dropped route): queries time out instead of being refused.
  blackhole.py IP
"""
import socket
import sys
import threading

ip = sys.argv[1]
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
u.bind((ip, 53))
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind((ip, 53))
t.listen(16)
held = []


def tcp():
    while True:
        c, _ = t.accept()
        held.append(c)  # keep the connection open, never reply


threading.Thread(target=tcp, daemon=True).start()
while True:
    u.recvfrom(4096)
