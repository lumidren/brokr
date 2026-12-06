#!/usr/bin/env python3
"""Publish one retained message (MQTT 3.1.1, QoS 1) to seed the lab brokers. Stdlib only.

    python3 lab/seed.py --port 11883 --topic config/alice --payload '{"interval": 30}'
    python3 lab/seed.py --port 48883 --tls --ca certs/ca.pem --cert certs/seeder.pem \
        --key certs/seeder.key --user seeder --password-env LAB_PW_SEEDER --topic config/alice ...
"""
import argparse
import os
import socket
import ssl
import struct
import sys


def varint(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def s(b):
    return struct.pack("!H", len(b)) + b


def packet(first, body):
    return bytes([first]) + varint(len(body)) + body


def read_packet(sock):
    first = sock.recv(1)
    if not first:
        raise ConnectionError("closed")
    mult, length = 1, 0
    while True:
        b = sock.recv(1)[0]
        length += (b & 0x7F) * mult
        mult *= 128
        if not b & 0x80:
            break
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            raise ConnectionError("closed")
        body += chunk
    return first[0], body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--ca")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--server-name", default="localhost")
    ap.add_argument("--user")
    ap.add_argument("--password-env")
    ap.add_argument("--client-id", default="brokr-lab-seeder")
    ap.add_argument("--topic", required=True)
    ap.add_argument("--payload", required=True)
    a = ap.parse_args()

    sock = socket.create_connection((a.host, a.port), timeout=10)
    if a.tls:
        ctx = ssl.create_default_context(cafile=a.ca)
        if a.cert:
            ctx.load_cert_chain(a.cert, a.key)
        sock = ctx.wrap_socket(sock, server_hostname=a.server_name)

    flags = 0x02
    payload = s(a.client_id.encode())
    if a.user:
        flags |= 0x80
        payload += s(a.user.encode())
    if a.password_env:
        flags |= 0x40
        payload += s(os.environ[a.password_env].encode())
    sock.sendall(packet(0x10, s(b"MQTT") + bytes([4, flags]) + struct.pack("!H", 30) + payload))
    kind, body = read_packet(sock)
    if kind >> 4 != 2 or body[1] != 0:
        sys.exit(f"CONNACK refused: {body.hex()}")

    sock.sendall(packet(0x33, s(a.topic.encode()) + struct.pack("!H", 1) + a.payload.encode()))
    kind, body = read_packet(sock)
    if kind >> 4 != 4:
        sys.exit(f"expected PUBACK, got packet type {kind >> 4}")
    sock.sendall(packet(0xE0, b""))
    sock.close()
    print(f"seeded retained {a.topic} on port {a.port}")


if __name__ == "__main__":
    main()
