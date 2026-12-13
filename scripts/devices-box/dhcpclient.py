#!/usr/bin/env python3
"""A DHCPv4 client for the device inventory box test: takes a lease the way
a LAN device does, with a host name and a client identifier of its choice.
Runs inside the client namespace; python3 stdlib only, Linux.

usage: dhcpclient.py lease IFACE [--hostname NAME] [--client-id HEX] [--timeout S]
       dhcpclient.py discover IFACE [--hostname NAME] [--client-id HEX] [--timeout S]
       dhcpclient.py renew IFACE ADDRESS [--hostname NAME] [--client-id HEX] [--timeout S]
       dhcpclient.py release IFACE ADDRESS SERVER [--client-id HEX]

Each prints one JSON object and exits 0, or prints {"error": "..."} and
exits 1.

  lease    DISCOVER, OFFER, REQUEST, ACK with the broadcast flag set (the
           interface needs no address): address, mask, router, dns, lease,
           server. It does not configure the interface; the caller does.
  discover a DISCOVER only: the address offered ("offered"); the client never
           requests it, so the server holds it as an offer and nothing more.
  renew    a REQUEST as a client that holds ADDRESS sends it when half the
           lease time has passed (ciaddr set, no requested-address and no
           server option). The interface must have ADDRESS: the answer comes
           to it. Without --hostname the request carries no host name.
  release  a DHCPRELEASE for ADDRESS to SERVER. Nothing answers it.

--client-id is the whole option 61 value in hex (type byte included); without
it the client identifier is 01 followed by the interface's MAC.
"""
import argparse
import json
import random
import socket
import struct
import sys
import time

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
DHCP_MAGIC = b"\x63\x82\x53\x63"
DISCOVER, OFFER, REQUEST, ACK, NAK, RELEASE = 1, 2, 3, 5, 6, 7


def fail(message):
    print(json.dumps({"error": message}))
    sys.exit(1)


def mac_of(iface):
    try:
        with open("/sys/class/net/%s/address" % iface) as f:
            text = f.read().strip()
    except OSError as err:
        fail("no interface %s: %s" % (iface, err))
    return bytes(int(part, 16) for part in text.split(":"))


def open_socket(iface):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode() + b"\0")
    try:
        sock.bind(("0.0.0.0", 68))
    except OSError as err:
        fail("bind port 68 on %s: %s" % (iface, err))
    return sock


def option(code, value):
    return bytes([code, len(value)]) + value


def message(kind, mac, xid, ciaddr, broadcast, options):
    head = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000 if broadcast else 0, socket.inet_aton(ciaddr),
                       b"\0" * 4, b"\0" * 4, b"\0" * 4, mac + b"\0" * 10, b"\0" * 64, b"\0" * 128)
    return head + DHCP_MAGIC + option(53, bytes([kind])) + options + bytes([255])


def parse_options(data):
    out, at = {}, 0
    while at < len(data):
        code = data[at]
        if code == 255:
            break
        if code == 0:
            at += 1
            continue
        if at + 1 >= len(data):
            break
        size = data[at + 1]
        out[code] = out.get(code, b"") + data[at + 2:at + 2 + size]
        at += 2 + size
    return out


def ipv4_list(data):
    return [socket.inet_ntoa(data[i:i + 4]) for i in range(0, len(data) - len(data) % 4, 4)]


def wait_reply(sock, xid, kinds, deadline, what):
    """The first reply to xid whose message type is in kinds: (type, packet,
    options)."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            fail("no %s within the timeout" % what)
        sock.settimeout(left)
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if len(data) < 240 or data[0] != 2 or struct.unpack("!I", data[4:8])[0] != xid or data[236:240] != DHCP_MAGIC:
            continue
        found = parse_options(data[240:])
        kind = found.get(53, b"\0")[0]
        if kind in kinds:
            return kind, data, found


def identity(args, mac):
    """The options every message of this client carries."""
    client_id = bytes.fromhex(args.client_id) if args.client_id else b"\x01" + mac
    out = option(61, client_id)
    if args.hostname:
        out += option(12, args.hostname.encode())
    return out


def result(data, found):
    return {
        "address": socket.inet_ntoa(data[16:20]),
        "mask": socket.inet_ntoa(found[1]) if len(found.get(1, b"")) == 4 else None,
        "router": ipv4_list(found.get(3, b"")),
        "dns": ipv4_list(found.get(6, b"")),
        "lease": struct.unpack("!I", found[51])[0] if len(found.get(51, b"")) == 4 else None,
        "server": socket.inet_ntoa(found[54]) if len(found.get(54, b"")) == 4 else None,
    }


def lease(args):
    mac = mac_of(args.iface)
    xid = random.getrandbits(32)
    sock = open_socket(args.iface)
    deadline = time.monotonic() + args.timeout
    wanted = option(55, bytes([1, 3, 6, 51, 54]))
    sock.sendto(message(DISCOVER, mac, xid, "0.0.0.0", True, identity(args, mac) + wanted), ("255.255.255.255", 67))
    _, offer, found = wait_reply(sock, xid, (OFFER,), deadline, "DHCPOFFER")
    if len(found.get(54, b"")) != 4:
        fail("the DHCPOFFER names no server")
    request = identity(args, mac) + option(50, offer[16:20]) + option(54, found[54]) + wanted
    sock.sendto(message(REQUEST, mac, xid, "0.0.0.0", True, request), ("255.255.255.255", 67))
    kind, ack, found = wait_reply(sock, xid, (ACK, NAK), deadline, "DHCPACK")
    if kind == NAK:
        fail("the server refused %s (DHCPNAK)" % socket.inet_ntoa(offer[16:20]))
    print(json.dumps(result(ack, found)))


def discover(args):
    mac = mac_of(args.iface)
    xid = random.getrandbits(32)
    sock = open_socket(args.iface)
    deadline = time.monotonic() + args.timeout
    sock.sendto(message(DISCOVER, mac, xid, "0.0.0.0", True, identity(args, mac) + option(55, bytes([1, 3, 6, 51, 54]))),
                ("255.255.255.255", 67))
    _, offer, found = wait_reply(sock, xid, (OFFER,), deadline, "DHCPOFFER")
    print(json.dumps({"offered": socket.inet_ntoa(offer[16:20]),
                      "server": socket.inet_ntoa(found[54]) if len(found.get(54, b"")) == 4 else None}))


def renew(args):
    mac = mac_of(args.iface)
    xid = random.getrandbits(32)
    sock = open_socket(args.iface)
    deadline = time.monotonic() + args.timeout
    request = identity(args, mac) + option(55, bytes([1, 3, 6, 51, 54]))
    sock.sendto(message(REQUEST, mac, xid, args.address, False, request), ("255.255.255.255", 67))
    kind, ack, found = wait_reply(sock, xid, (ACK, NAK), deadline, "DHCPACK")
    if kind == NAK:
        fail("the server refused the renewal of %s (DHCPNAK)" % args.address)
    print(json.dumps(result(ack, found)))


def release(args):
    mac = mac_of(args.iface)
    sock = open_socket(args.iface)
    options = identity(args, mac) + option(54, socket.inet_aton(args.server))
    sock.sendto(message(RELEASE, mac, random.getrandbits(32), args.address, False, options), (args.server, 67))
    print(json.dumps({"released": args.address}))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for name, extra in (("lease", ()), ("discover", ()), ("renew", ("address",)), ("release", ("address", "server"))):
        p = sub.add_parser(name)
        p.add_argument("iface")
        for arg in extra:
            p.add_argument(arg)
        p.add_argument("--hostname", default="")
        p.add_argument("--client-id", default="")
        p.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    try:
        {"lease": lease, "discover": discover, "renew": renew, "release": release}[args.command](args)
    except OSError as err:
        fail("%s on %s: %s" % (args.command, args.iface, err))


if __name__ == "__main__":
    main()
