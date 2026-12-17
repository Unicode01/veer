#!/usr/bin/env python3
"""A list server for the dns_core box test.

usage: fakehttp.py <address> <port> <control file> <log file>

Serves /list.txt: a hosts file of generated names, read from the control
file (JSON) at every request so the test can change it between fetches:

  {"count": 500000, "version": 0, "ranges": true}

  count     names n0.blk.test .. n<count-1>.blk.test, as "0.0.0.0 <name>"
  version   1000 more names v<version>-<j>.blk.test: another version is
            another file (another ETag and Last-Modified)
  ranges    false: every answer is the whole file (Range ignored)

Answers Range (206 with Content-Range, 416 past the end), If-Range
(the whole new file when it names another version), If-None-Match and
If-Modified-Since (304). Writes one line per request to the log:
"GET /list.txt range=bytes=0-1048575 status=206 bytes=1048576".
"""
import json
import sys
import threading
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
CACHE = {}


def control(path):
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    return int(data.get("count", 1000)), int(data.get("version", 0)), data.get("ranges", True) is not False


def body(count, version):
    key = (count, version)
    with LOCK:
        if key not in CACHE:
            CACHE.clear()
            lines = ["# dns_core box test list, version %d\n" % version]
            lines.extend("0.0.0.0 n%d.blk.test\n" % i for i in range(count))
            lines.extend("0.0.0.0 v%d-%d.blk.test\n" % (version, j) for j in range(1000))
            CACHE[key] = "".join(lines).encode()
        return CACHE[key]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def note(self, status, size):
        with LOCK:
            LOG.write("%s %s range=%s status=%d bytes=%d\n" % (self.command, self.path, self.headers.get("Range", "-"), status, size))
            LOG.flush()

    def send(self, status, headers, payload=b""):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)
        self.note(status, len(payload))

    def do_GET(self):
        if self.path.split("?")[0] != "/list.txt":
            self.send(404, [("Content-Type", "text/plain")], b"not found\n")
            return
        count, version, ranges = control(CONTROL)
        data = body(count, version)
        etag = '"%d-%d"' % (count, version)
        modified = formatdate(1765000000 + version * 3600, usegmt=True)
        headers = [("Content-Type", "text/plain"), ("ETag", etag), ("Last-Modified", modified), ("Accept-Ranges", "bytes" if ranges else "none")]
        if self.headers.get("If-None-Match") == etag or (not self.headers.get("If-None-Match") and self.headers.get("If-Modified-Since") == modified):
            self.send(304, headers)
            return
        wanted = self.headers.get("Range", "")
        if_range = self.headers.get("If-Range")
        fresh = if_range is None or if_range in (etag, modified)
        if ranges and fresh and wanted.startswith("bytes="):
            first, _, last = wanted[6:].partition("-")
            try:
                first = int(first)
                last = min(int(last) if last else len(data) - 1, len(data) - 1)
            except ValueError:
                first, last = 0, len(data) - 1
            if first >= len(data):
                self.send(416, headers + [("Content-Range", "bytes */%d" % len(data))])
                return
            self.send(206, headers + [("Content-Range", "bytes %d-%d/%d" % (first, last, len(data)))], data[first:last + 1])
            return
        self.send(200, headers, data)


if __name__ == "__main__":
    address, port, CONTROL, log_path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    LOG = open(log_path, "a")
    ThreadingHTTPServer((address, port), Handler).serve_forever()
