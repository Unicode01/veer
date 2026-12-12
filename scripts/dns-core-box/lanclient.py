#!/usr/bin/env python3
"""A LAN client's view of the router's address services, for the dns_core
box test (the lan part). Runs inside the client namespace; python3 stdlib
only, Linux.

usage: lanclient.py dhcp4 IFACE [timeout_s]
       lanclient.py ra IFACE [timeout_s]
       lanclient.py dhcp6 IFACE [timeout_s] [info|solicit]

Each prints one JSON object and exits 0, or prints {"error": "..."} and
exits 1.

  dhcp4  sends a DHCPDISCOVER (broadcast flag set, the interface needs no
         address) and reads the OFFER: yiaddr, router, dns, lease, server.
         Nothing is requested, so the server's pool is not used up.
  ra     sends a Router Solicitation to ff02::2 and reads the first Router
         Advertisement: prefixes, rdnss, rdnss_lifetime. The interface needs
         its link-local address (no DAD in the rig). A router answers
         solicitations at most every 3 s, so give it a timeout above that.
  dhcp6  sends an Information-request to ff02::1:2 (or a Solicit with
         "solicit") and reads option 23 (dns) of the answer.
"""
import json
import os
import random
import socket
import struct
import sys
import time

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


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


def ifindex_of(iface):
    try:
        return socket.if_nametoindex(iface)
    except OSError as err:
        fail("no interface %s: %s" % (iface, err))


def bind_device(sock, iface):
    sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode() + b"\0")


def xid_for(mac):
    # Random, with the MAC folded in so two clients never share one.
    return (random.getrandbits(32) ^ int.from_bytes(mac[2:6], "big")) & 0xFFFFFFFF


# --- DHCPv4 ------------------------------------------------------------------

DHCP_MAGIC = b"\x63\x82\x53\x63"


def dhcp4(iface, timeout):
    mac = mac_of(iface)
    xid = xid_for(mac)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    bind_device(sock, iface)
    try:
        sock.bind(("0.0.0.0", 68))
    except OSError as err:
        fail("bind port 68 on %s: %s" % (iface, err))
    packet = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                         mac + b"\0" * 10, b"\0" * 64, b"\0" * 128)
    options = DHCP_MAGIC
    options += bytes([53, 1, 1])  # DHCPDISCOVER
    options += bytes([61, 7, 1]) + mac  # client identifier
    options += bytes([55, 5, 1, 3, 6, 51, 54])  # mask, router, DNS, lease, server
    options += bytes([255])
    try:
        sock.sendto(packet + options, ("255.255.255.255", 67))
    except OSError as err:
        fail("send DHCPDISCOVER on %s: %s" % (iface, err))
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            fail("no DHCPOFFER on %s within %.1f s" % (iface, timeout))
        sock.settimeout(left)
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if len(data) < 240 or data[0] != 2 or struct.unpack("!I", data[4:8])[0] != xid or data[236:240] != DHCP_MAGIC:
            continue
        found = parse_dhcp4_options(data[240:])
        if found.get(53) != b"\x02":
            continue
        result = {
            "yiaddr": socket.inet_ntoa(data[16:20]),
            "router": ipv4_list(found.get(3, b"")),
            "dns": ipv4_list(found.get(6, b"")),
            "lease": struct.unpack("!I", found[51])[0] if len(found.get(51, b"")) == 4 else None,
            "server": socket.inet_ntoa(found[54]) if len(found.get(54, b"")) == 4 else None,
        }
        print(json.dumps(result))
        return


def parse_dhcp4_options(data):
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


def ipv6_list(data):
    return [socket.inet_ntop(socket.AF_INET6, data[i:i + 16]) for i in range(0, len(data) - len(data) % 16, 16)]


# --- Router Advertisement ------------------------------------------------------


def ra(iface, timeout):
    index = ifindex_of(iface)
    mac = mac_of(iface)
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    except OSError as err:
        fail("raw ICMPv6 socket: %s" % err)
    bind_device(sock, iface)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    # The hop limit of what arrives: a real RA has 255.
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
    # RS: type 133, code 0, checksum (the kernel fills it in), reserved;
    # a source link-layer address option.
    solicitation = struct.pack("!BBHI", 133, 0, 0, 0) + bytes([1, 1]) + mac
    try:
        sock.sendto(solicitation, ("ff02::2", 0, 0, index))
    except OSError as err:
        fail("send RS on %s: %s" % (iface, err))
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            fail("no RA on %s within %.1f s" % (iface, timeout))
        sock.settimeout(left)
        try:
            data, ancillary, _, source = sock.recvmsg(4096, socket.CMSG_SPACE(4))
        except socket.timeout:
            continue
        if len(data) < 16 or data[0] != 134 or data[1] != 0:
            continue
        hops = None
        for level, kind, value in ancillary:
            if level == socket.IPPROTO_IPV6 and kind == socket.IPV6_HOPLIMIT and len(value) >= 4:
                hops = struct.unpack("i", value[:4])[0]
        if hops is not None and hops != 255:
            continue
        result = {"router": source[0].split("%")[0], "router_lifetime": struct.unpack("!H", data[6:8])[0], "prefixes": [], "rdnss": [], "rdnss_lifetime": None}
        at = 16
        while at + 2 <= len(data):
            kind, size = data[at], data[at + 1] * 8
            if size == 0 or at + size > len(data):
                break
            body = data[at:at + size]
            if kind == 3 and size == 32:
                prefix = socket.inet_ntop(socket.AF_INET6, body[16:32])
                result["prefixes"].append({
                    "prefix": "%s/%d" % (prefix, body[2]),
                    "flags": body[3],
                    "valid": struct.unpack("!I", body[4:8])[0],
                    "preferred": struct.unpack("!I", body[8:12])[0],
                })
            elif kind == 25 and size >= 24:
                result["rdnss_lifetime"] = struct.unpack("!I", body[4:8])[0]
                result["rdnss"].extend(ipv6_list(body[8:]))
            at += size
        print(json.dumps(result))
        return


# --- DHCPv6 ------------------------------------------------------------------


def dhcp6(iface, timeout, mode):
    index = ifindex_of(iface)
    mac = mac_of(iface)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bind_device(sock, iface)
    try:
        sock.bind(("::", 546, 0, index))
    except OSError as err:
        fail("bind port 546 on %s: %s" % (iface, err))
    xid = os.urandom(3)
    duid = struct.pack("!HH", 3, 1) + mac  # DUID-LL, Ethernet
    msg_type = 1 if mode == "solicit" else 11
    message = bytes([msg_type]) + xid
    message += struct.pack("!HH", 1, len(duid)) + duid  # client identifier
    message += struct.pack("!HHHH", 6, 4, 23, 24)  # option request: DNS servers, domain list
    message += struct.pack("!HHH", 8, 2, 0)  # elapsed time
    if mode == "solicit":
        iaid = int.from_bytes(mac[2:6], "big")
        message += struct.pack("!HHIII", 3, 12, iaid, 0, 0)  # IA_NA
    try:
        sock.sendto(message, ("ff02::1:2", 547, 0, index))
    except OSError as err:
        fail("send DHCPv6 on %s: %s" % (iface, err))
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            fail("no DHCPv6 answer to %s on %s within %.1f s" % ("Solicit" if mode == "solicit" else "Information-request", iface, timeout))
        sock.settimeout(left)
        try:
            data, source = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if len(data) < 4 or data[0] not in (2, 7) or data[1:4] != xid:
            continue
        result = {"type": "advertise" if data[0] == 2 else "reply", "server": source[0].split("%")[0], "dns": [], "addresses": []}
        at = 4
        while at + 4 <= len(data):
            code, size = struct.unpack("!HH", data[at:at + 4])
            body = data[at + 4:at + 4 + size]
            if code == 23:
                result["dns"].extend(ipv6_list(body))
            elif code == 3 and size >= 12:
                inner = 12
                while inner + 4 <= len(body):
                    sub, sub_size = struct.unpack("!HH", body[inner:inner + 4])
                    if sub == 5 and sub_size >= 24:
                        result["addresses"].append(socket.inet_ntop(socket.AF_INET6, body[inner + 4:inner + 20]))
                    inner += 4 + sub_size
            at += 4 + size
        print(json.dumps(result))
        return


def main(argv):
    if len(argv) < 3 or argv[1] not in ("dhcp4", "ra", "dhcp6"):
        fail("usage: lanclient.py dhcp4|ra|dhcp6 IFACE [timeout_s] [info|solicit]")
    iface = argv[2]
    try:
        timeout = float(argv[3]) if len(argv) > 3 else 3.0
    except ValueError:
        fail("timeout must be a number of seconds")
    if argv[1] == "dhcp4":
        dhcp4(iface, timeout)
    elif argv[1] == "ra":
        ra(iface, timeout)
    else:
        mode = argv[4] if len(argv) > 4 else "info"
        if mode not in ("info", "solicit"):
            fail("dhcp6 mode must be info or solicit")
        dhcp6(iface, timeout, mode)


if __name__ == "__main__":
    main(sys.argv)
