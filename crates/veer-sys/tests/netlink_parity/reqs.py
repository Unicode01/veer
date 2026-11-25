"""Prints the netlink requests (port id 0, user to kernel) of an nlmon pcap,
one per line: protocol, then the message hex with the sequence zeroed."""
import struct
import sys


def requests(path):
    d = open(path, 'rb').read()
    off = 24
    out = []
    while off + 16 <= len(d):
        _, _, incl, _ = struct.unpack('<IIII', d[off:off + 16])
        off += 16
        p = d[off:off + incl]
        off += incl
        proto = struct.unpack('>H', p[14:16])[0]
        b = p[16:]
        while len(b) >= 16:
            ln, ty, fl, seq, pid = struct.unpack('<IHHII', b[:16])
            if ln < 16 or ln > len(b):
                break
            msg = bytearray(b[:ln])
            if pid == 0 and ty not in (2, 3):
                msg[8:12] = b'\0\0\0\0'
                out.append('%d %s' % (proto, msg.hex()))
            b = b[(ln + 3) & ~3:]
    return out


for line in requests(sys.argv[1]):
    print(line)
