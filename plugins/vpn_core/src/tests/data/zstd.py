"""Writes zstd.txt, the frames src/zstd.rs is tested with: each line is the
recipe of a content (kind:size/options) and the frame the reference encoder
packs it into. Needs Python 3.14 or later.

usage: py -I zstd.py > zstd.txt
"""
import sys
from compression import zstd


def content(kind, size):
    seed = 0x2545F491

    def random():
        nonlocal seed
        seed ^= seed << 13 & 0xFFFFFFFF
        seed ^= seed >> 17
        seed ^= seed << 5 & 0xFFFFFFFF
        return seed

    out = bytearray()
    while len(out) < size:
        if kind == "zero":
            out.append(0)
        elif kind == "random":
            out.append(random() & 0xFF)
        elif kind == "skew":
            out.append((random() & random() & random() & 0x3F) + 48)
        elif kind == "ranges":
            start = random() & 0x3FFFFF00
            for end in (start, start | 0xFF):
                out += bytes(10) + b"\xff\xff" + end.to_bytes(4, "big")
        elif kind == "text":
            out += b"%d.%d.0.0/16\n" % (random() % 224, random() % 256)
    return bytes(out[:size])


CASES = [
    ("zero", 0), ("zero", 1), ("zero", 300), ("zero", 400000), ("random", 5), ("random", 1200), ("skew", 60), ("skew", 400), ("skew", 2500),
    ("ranges", 64), ("ranges", 1600), ("ranges", 6400), ("text", 200), ("text", 3000), ("text", 9000),
]
P = zstd.CompressionParameter
out = ["# recipe, frame in hex; written by zstd.py (zstd %s)" % zstd.zstd_version]
for kind, size in CASES:
    data = content(kind, size)
    levels = [1, 3, 19] if 60 < size < 100000 else [3]
    for level in levels:
        check = level != 3
        frame = zstd.compress(data, options={P.compression_level: level, P.checksum_flag: check, P.content_size_flag: level != 1})
        assert zstd.decompress(frame) == data
        out.append("%s:%d/%d%s %s" % (kind, size, level, "c" if check else "", frame.hex()))
sys.stdout.buffer.write(("\n".join(out) + "\n").encode())
