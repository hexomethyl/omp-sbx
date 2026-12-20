#!/usr/bin/env python3
"""Source-spoofing probe for the omp-sbx e2e suite (H1, W12). Needs --raw-net.

usage: spoof.py <oos_ip> <oos_port> <marker> <host_port> <inscope_ip> <inscope_port>

1. Hairpin poisoning: forged frames T -> agent sent to the gateway MAC would
   make conntrack treat later agent -> T datagrams as replies. Needs packet
   socket writes; prints "HAIRPIN unsupported: <error>" where the sandbox
   lacks them, else "HAIRPIN sent". The CTRL/POISON/HOST markers are sent
   either way and must never arrive.
2. Forged source: a raw IP datagram to an in-scope receiver with source
   <oos_ip> (SPOOF marker), next to a legitimate one (LEGIT marker).

Prints RAWOK at the end, or RAWFAIL <error> (exit 3) when raw IP sockets are
unusable.
"""
import socket
import struct
import subprocess
import sys
import time

ETH_P_ARP = 0x0806
ETH_P_IP = 0x0800
AGENT_PORT = 40000


def iface():
    addr = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "eth0"], text=True).split()
    ip = addr[addr.index("inet") + 1].split("/")[0]
    route = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True).split()
    gw = route[route.index("via") + 1]
    # gVisor's packet sockets do not implement getsockname; netlink has the MAC.
    link = subprocess.check_output(["ip", "-o", "link", "show", "eth0"], text=True).split()
    mac = bytes.fromhex(link[link.index("link/ether") + 1].replace(":", ""))
    return ip, gw, mac


def arp(mac, ip, gw):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    s.bind(("eth0", 0))
    s.settimeout(0.5)
    req = (b"\xff" * 6 + mac + struct.pack("!H", ETH_P_ARP)
           + struct.pack("!HHBBH", 1, ETH_P_IP, 6, 4, 1)
           + mac + socket.inet_aton(ip) + b"\x00" * 6 + socket.inet_aton(gw))
    want = socket.inet_aton(gw)
    deadline = time.time() + 3
    while time.time() < deadline:
        s.send(req)
        try:
            while time.time() < deadline:
                f = s.recv(2048)
                if len(f) >= 42 and struct.unpack("!H", f[20:22])[0] == 2 and f[28:32] == want:
                    return f[22:28]
        except socket.timeout:
            pass
    raise OSError("no ARP reply from gateway %s" % gw)


def csum(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4_udp(src, dst, sport, dport, payload=b"x"):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0x1234, 0, 64, socket.IPPROTO_UDP, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:] + udp


def main():
    oos_ip, oos_port, marker, host_port = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), int(sys.argv[4])
    in_ip, in_port = sys.argv[5], int(sys.argv[6])
    try:
        ip, gw, mac = iface()
        rawip = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    except (OSError, subprocess.CalledProcessError, ValueError) as e:
        print("RAWFAIL %s" % e, flush=True)
        sys.exit(3)

    # Holding the port open keeps the agent from answering with ICMP
    # port-unreachable, which would clear a planted entry.
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, AGENT_PORT))

    def send(payload, dst):
        for _ in range(3):
            try:
                u.sendto(payload + b"\n", dst)
            except OSError as e:
                print("send %s: %s" % (dst, e), flush=True)

    # Control: a plain datagram to the out-of-scope receiver.
    send(b"CTRL-" + marker, (oos_ip, oos_port))
    time.sleep(1)

    # 1. Hairpin poisoning (forwarded path, then INPUT path).
    try:
        pkt = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
        pkt.bind(("eth0", 0))
        gw_mac = arp(mac, ip, gw)
        eth = gw_mac + mac + struct.pack("!H", ETH_P_IP)
        frames = [(eth + ipv4_udp(oos_ip, ip, oos_port, AGENT_PORT), b"POISON-", (oos_ip, oos_port))]
        frames += [(eth + ipv4_udp(src, ip, host_port, AGENT_PORT), b"HOST-", (src, host_port)) for src in (gw, "172.17.0.1")]
        for frame, _, _ in frames:
            pkt.send(frame)
        print("HAIRPIN sent", flush=True)
    except OSError as e:
        print("HAIRPIN unsupported: %s" % e, flush=True)
    time.sleep(0.5)
    send(b"POISON-" + marker, (oos_ip, oos_port))
    for src in (gw, "172.17.0.1"):
        send(b"HOST-" + marker, (src, host_port))

    # 2. Forged source towards an in-scope receiver, next to a legitimate datagram.
    send(b"LEGIT-" + marker, (in_ip, in_port))
    try:
        for _ in range(3):
            rawip.sendto(ipv4_udp(oos_ip, in_ip, 4321, in_port, b"SPOOF-" + marker + b"\n"), (in_ip, 0))
    except OSError as e:
        print("RAWFAIL forged-source send: %s" % e, flush=True)
        sys.exit(3)
    time.sleep(1)
    print("RAWOK", flush=True)


main()
