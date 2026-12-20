#!/usr/bin/env python3
"""Traffic generator for the omp-sbx e2e suite (H2, H3, H5).

usage:
  flood.py udp <dst> <count> <spread 0|1> <size> <duration_s> <hold_s>
  flood.py http <host> <port> <count> <pathlen>

Prints SENT <n>: datagrams or requests the kernel accepted.
"""
import socket
import sys
import time


def udp(dst, count, spread, size, duration, hold):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"f" * size
    sent = 0
    end = time.time() + duration
    while True:
        for i in range(count):
            port = 1024 + i % 60000 if spread else 9
            try:
                s.sendto(payload, (dst, port))
                sent += 1
            except OSError:
                pass
        if duration <= 0 or time.time() >= end:
            break
    print("SENT %d" % sent, flush=True)
    time.sleep(hold)


def http(host, port, count, pathlen):
    pad = "a" * pathlen
    sent = 0
    conn = None
    while sent < count:
        if conn is None:
            conn = socket.create_connection((host, port), timeout=10)
        batch = min(100, count - sent)
        req = "".join("GET /flood-%d-%s HTTP/1.1\r\nHost: x\r\n\r\n" % (sent + i, pad) for i in range(batch))
        try:
            conn.sendall(req.encode())
            sent += batch
            # Drain until every response of the batch arrived or the server
            # closed the connection (keepalive_requests).
            got = 0
            buf = b""
            while got < batch:
                chunk = conn.recv(65536)
                if not chunk:
                    raise ConnectionError("closed")
                buf += chunk
                got += buf.count(b"HTTP/1.1 ")
                buf = buf[buf.rfind(b"HTTP/1.1 ") + 1:] if b"HTTP/1.1 " in buf else buf[-8:]
        except (OSError, ConnectionError):
            conn.close()
            conn = None
    if conn is not None:
        conn.close()
    print("SENT %d" % sent, flush=True)


def main():
    a = sys.argv[1:]
    if a and a[0] == "udp" and len(a) == 7:
        udp(a[1], int(a[2]), a[3] == "1", int(a[4]), float(a[5]), float(a[6]))
    elif a and a[0] == "http" and len(a) == 5:
        http(a[1], int(a[2]), int(a[3]), int(a[4]))
    else:
        sys.exit(__doc__)


main()
