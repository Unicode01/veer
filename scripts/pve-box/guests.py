#!/usr/bin/env python3
"""A managed network on the links of a Proxmox VE host. Runs as root inside
netns_wrap.sh; run.sh starts it.

  guest - tap|veth<id>i0 - fwbr<id>i0 - fwln<id>i0 = fwpr<id>p0 - vmbr0 [host] wan0 -- up

with firewall=1, and the guest's port straight on vmbr0 without it. The links
are made in the order of PVE::Network::tap_plug, with IPv6 off on all of them
but vmbr0 as Proxmox VE has it. A container is a namespace; a VM is a
namespace whose only link is joined to the tap by a process, as QEMU does it.
Both use the kernel's IPv6 autoconfiguration and a small DHCP client.

environment: PVE_VEER (the daemon), PVE_OUT. Every check prints PASS or FAIL;
the last line is "RESULT pass=N fail=N".
"""
import ctypes
import fcntl
import json
import os
import random
import re
import select
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VEER = os.environ.get("PVE_VEER", HERE + "/veer")
OUT = os.environ.get("PVE_OUT", HERE + "/out")
W = os.environ.get("TMPDIR", "/dev/shm") + "/pve"
TOKEN, PORT = "pve-box-token-0123456789abcdef", 18184
UP4, UP6 = "198.51.100.2", "2001:db8:ffff::2"
passed = failed = 0
daemon = None


def sh(*words, **more):
    return subprocess.run(words, check=True, capture_output=True, text=True, **more).stdout


def check(what, got, want):
    global passed, failed
    ok = want(got) if callable(want) else got == want
    passed, failed = passed + ok, failed + (not ok)
    print(f"{'PASS' if ok else 'FAIL'} {what}: {got}" + ("" if ok or callable(want) else f", want {want}"), flush=True)


def wait(what, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if what():
            return True
        time.sleep(0.05)
    return False


def no_ipv6(dev):
    open(f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6", "w").write("1")


def addresses(dev, scope):
    return [a["local"] for link in json.loads(sh("ip", "-j", "-6", "addr", "show", "dev", dev, "scope", scope))
            for a in link.get("addr_info", []) if "local" in a and not a.get("tentative")]


# --- inside a guest ---------------------------------------------------------------
def dhcp(seconds):
    """DISCOVER and REQUEST until there is an address; a client's timing
    (a first try at once, then every two seconds)."""
    mac = bytes.fromhex(open("/sys/class/net/eth0/address").read().strip().replace(":", ""))
    xid = random.randbytes(4)
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    raw.bind(("eth0", 0))

    def send(options):
        bootp = struct.pack("!BBBB4sHH4s4s4s4s", 1, 1, 6, 0, xid, 0, 0x8000, *[bytes(4)] * 4) + mac.ljust(16, b"\0") + bytes(192) + b"\x63\x82\x53\x63" + options + b"\xff"
        bootp = bootp.ljust(300, b"\0")
        udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bootp
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes(4), b"\xff" * 4)
        total = sum(struct.unpack("!10H", head))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        raw.send(b"\xff" * 6 + mac + b"\x08\x00" + head[:10] + struct.pack("!H", ~total & 0xFFFF) + head[12:] + udp)

    end, server, address, tries, message = time.time() + seconds, None, None, 0, b"\x35\x01\x01"
    while time.time() < end:
        send(message)
        tries += 1
        again = time.time() + 2
        while time.time() < again:
            if not select.select([raw], [], [], max(0, again - time.time()))[0]:
                break
            frame = raw.recv(2048)
            udp = frame[14 + (frame[14] & 15) * 4:]
            if frame[23] != 17 or udp[:4] != b"\x00\x43\x00\x44" or udp[12:16] != xid:
                continue
            address, kind, at, options = udp[24:28], 0, 0, udp[248:]
            while at < len(options) and options[at] != 255:
                code, size = options[at], options[at + 1]
                value = options[at + 2:at + 2 + size]
                kind = value[0] if code == 53 else kind
                server = value if code == 54 else server
                at += 2 + size
            if kind == 2:
                message = b"\x35\x01\x03\x32\x04" + address + b"\x36\x04" + server
                send(message)
            elif kind == 5:
                return socket.inet_ntoa(address), tries
    return None, tries


def guest(started, seconds):
    """What a guest gets and after how long, as one line of JSON."""
    started, seconds, got = float(started), float(seconds), {}
    address, got["dhcp_tries"] = dhcp(seconds)
    got["address"], got["lease_after"] = address, round(time.time() - started, 1)
    if address:
        sh("ip", "addr", "replace", address + "/24", "dev", "eth0")
        sh("ip", "route", "replace", "default", "via", "10.0.0.1")

    def slaac():
        return [a for a in addresses("eth0", "global") if a.startswith("fd50:cafe:")]

    wait(slaac, max(0.1, started + seconds - time.time()))
    got["slaac"], got["slaac_after"] = (slaac() or [None])[0], round(time.time() - started, 1)
    got["router"] = next((r.get("gateway") for r in json.loads(sh("ip", "-j", "-6", "route", "show", "default"))), None)
    for name, far in (("ipv4", UP4), ("ipv6", UP6)):
        try:
            with socket.create_connection((far, 7777), 3) as s:
                got[name] = s.recv(64).decode().strip()
        except OSError as err:
            got[name] = type(err).__name__
    print(json.dumps(got))


def far_side():
    class Hello(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(b"hello\n")

    class Server(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6
        allow_reuse_address = daemon_threads = True

    Server(("::", 7777), Hello).serve_forever()


def open_tap(name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x0002 | 0x1000))  # TUNSETIFF, IFF_TAP | IFF_NO_PI
    return fd


def qemu(tap, ns):
    """Holds the VM's tap and passes frames between it and the VM's eth0."""
    host = open_tap(tap)
    if ctypes.CDLL(None).setns(os.open("/run/netns/" + ns, os.O_RDONLY), 0x40000000):  # CLONE_NEWNET
        sys.exit("setns failed")
    inside = open_tap("eth0")
    print("ready", flush=True)
    while True:
        for fd in select.select([host, inside], [], [])[0]:
            try:
                os.write(inside if fd == host else host, os.read(fd, 65536))
            except OSError:
                pass  # the other side is not up yet


# --- the host ---------------------------------------------------------------------
class Guest:
    def __init__(self, vmid, kind, firewall):
        self.vmid, self.kind, self.firewall = vmid, kind, firewall
        self.ns, self.port = f"g{vmid}", ("tap" if kind == "vm" else "veth") + f"{vmid}i0"
        self.mac = "bc:24:11:00:%02x:%02x" % divmod(vmid, 256)
        self.process = self.inside = None
        line = f"bridge=vmbr0{',firewall=1' if firewall else ''}"
        if kind == "vm":
            path, text = "qemu-server", f"name: vm{vmid}\nnet0: virtio={self.mac.upper()},{line}\n"
        else:
            path, text = "lxc", f"hostname: ct{vmid}\nnet0: name=eth0,{line},hwaddr={self.mac.upper()},type=veth\n"
        open(f"/etc/pve/{path}/{vmid}.conf", "w").write(text)

    def start(self, script=0.0, step=0.02, seconds=12):
        """Starts the guest; script: how long pve-bridge takes to get going,
        step: to its next command. The guest's system is up at once."""
        sh("ip", "netns", "add", self.ns)
        if self.kind == "vm":
            self.process = subprocess.Popen([sys.executable, __file__, "qemu", self.port, self.ns], stdout=subprocess.PIPE, text=True)
            self.process.stdout.readline()
            sh("ip", "-n", self.ns, "link", "set", "eth0", "address", self.mac)
        else:
            sh("ip", "link", "add", self.port, "type", "veth", "peer", "name", "eth0", "netns", self.ns, "address", self.mac)
        time.sleep(script)
        no_ipv6(self.port)
        sh("ip", "link", "set", self.port, "up", "promisc", "on")
        if self.firewall:
            fwbr, fwln, fwpr = f"fwbr{self.vmid}i0", f"fwln{self.vmid}i0", f"fwpr{self.vmid}p0"
            for words in (("add", fwbr, "type", "bridge"), ("add", fwln, "type", "veth", "peer", "name", fwpr)):
                time.sleep(step)
                sh("ip", "link", *words)
                for dev in (fwbr,) if words[1] == fwbr else (fwln, fwpr):
                    no_ipv6(dev)
                    sh("ip", "link", "set", dev, "up")
            for dev, master in ((fwpr, "vmbr0"), (fwln, fwbr), (self.port, fwbr)):
                time.sleep(step)
                sh("ip", "link", "set", dev, "master", master)
        else:
            sh("ip", "link", "set", self.port, "master", "vmbr0")
        plugged = time.time()
        sh("ip", "-n", self.ns, "link", "set", "eth0", "up")
        self.inside = subprocess.Popen(["ip", "netns", "exec", self.ns, sys.executable, __file__, "guest", str(plugged), str(seconds)], stdout=subprocess.PIPE, text=True)

    def result(self):
        out = self.inside.communicate(timeout=90)[0]
        return json.loads(out) if out else {}

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()
        sh("ip", "netns", "del", self.ns)
        wait(lambda: not os.path.exists("/sys/class/net/" + self.port), 5)
        if self.firewall:
            time.sleep(0.2)
            sh("ip", "link", "del", f"fwpr{self.vmid}p0")
            sh("ip", "link", "del", f"fwbr{self.vmid}i0")


def api(method, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as reply:
            return reply.status, json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()[:600]


def log():
    return open(OUT + "/veer.log", errors="replace").read()


def start_daemon():
    global daemon
    daemon = subprocess.Popen([VEER, "-config", W + "/config.json"], cwd=W, stdout=open(OUT + "/veer.log", "a"), stderr=subprocess.STDOUT)

    def up():
        try:
            return api("GET", "/api/managed-networks")[0] == 200
        except OSError:
            return False

    if not wait(up, 40):
        sys.exit("the daemon did not come up:\n" + log()[-2000:])


def network():
    # A private /etc/pve: the wrapper's mount namespace is its own.
    shutil.copytree("/etc", W + "/etc", symlinks=True, ignore=shutil.ignore_patterns("pve", "shadow*", "gshadow*"))
    for path in ("qemu-server", "lxc"):
        os.makedirs(W + "/etc/pve/" + path)
    sh("mount", "--bind", W + "/etc", "/etc")
    # As on Debian: with a reverse path filter a guest's firewall bridge does
    # not answer ARP requests for the gateway.
    sh("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
    sh("ip", "netns", "add", "up")
    sh("ip", "-n", "up", "link", "set", "lo", "up")
    sh("ip", "link", "add", "wan0", "type", "veth", "peer", "name", "eth0", "netns", "up")
    sh("ip", "link", "add", "vmbr0", "address", "02:00:00:00:00:01", "type", "bridge")
    for dev in ("wan0", "vmbr0"):
        sh("ip", "link", "set", dev, "up")
    sh("ip", "-n", "up", "link", "set", "eth0", "up")
    for ns, dev, address in (("", "wan0", "198.51.100.1/24"), ("", "wan0", "2001:db8:ffff::1/64"), ("up", "eth0", UP4 + "/24"), ("up", "eth0", UP6 + "/64"), ("", "vmbr0", "fd50:cafe::1/48")):
        sh("ip", *(["-n", ns] if ns else []), "addr", "add", address, "dev", dev, *(["nodad"] if ":" in address else []))
    sh("ip", "-n", "up", "-6", "route", "add", "fd50:cafe::/48", "via", "2001:db8:ffff::1")


def served(guest, got, within):
    """A guest with everything, and how soon."""
    name = f"{guest.kind} {guest.vmid}{' with firewall=1' if guest.firewall else ''}"
    check(f"{name}: a lease within {within} s", (got.get("address"), got.get("lease_after"), got.get("dhcp_tries")), lambda v: bool(v[0]) and v[1] <= within)
    check(f"{name}: an address in its /64 within {within} s", (got.get("slaac"), got.get("slaac_after")), lambda v: bool(v[0]) and v[1] <= within)
    check(f"{name}: the router is vmbr0", [got.get("router")], addresses("vmbr0", "link"))
    check(f"{name}: reaches the other side", (got.get("ipv4"), got.get("ipv6")), ("hello", "hello"))
    prefix = ":".join((got.get("slaac") or "none").split(":")[:4])
    routes = json.loads(sh("ip", "-j", "-6", "route", "show", "proto", "static"))
    check(f"{name}: the route", [(r["dst"], r["dev"]) for r in routes if r["dst"].startswith(prefix)], [(f"{prefix}::/64", "vmbr0")])


def forwarded(guest, got):
    """A port forward of the host reaches the guest, and its replies return."""
    port = 8000 + guest.vmid
    code, body = api("POST", "/api/rules", {"in_interface": "wan0", "in_ip": "198.51.100.1", "in_port": port, "out_interface": "vmbr0", "out_ip": got.get("address"),
                                            "out_port": 7777, "protocol": "tcp", "remark": f"pve {guest.vmid}", "enabled": True})
    server = subprocess.Popen(["ip", "netns", "exec", guest.ns, sys.executable, __file__, "far"])
    client = f"import socket; s = socket.create_connection(('198.51.100.1', {port}), 2); s.settimeout(2); print(s.recv(64).decode().strip())"

    def hello():
        return subprocess.run(["ip", "netns", "exec", "up", sys.executable, "-c", client], capture_output=True, text=True).stdout.strip()

    wait(lambda: hello() == "hello", 8)
    check(f"{guest.kind} {guest.vmid}: a port forward reaches it", hello() if code < 300 else (code, body), "hello")
    server.kill()


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)
    network()
    json.dump({"web_bind": "127.0.0.1", "web_port": PORT, "web_token": TOKEN, "default_engine": "auto"}, open(W + "/config.json", "w"))
    far = subprocess.Popen(["ip", "netns", "exec", "up", sys.executable, __file__, "far"])
    masters, watching = set(), True

    def watch():  # whether a VM's tap was ever a port of vmbr0
        while watching:
            for name in ("tap202i0", "tap203i0"):
                try:
                    masters.add((name, os.path.basename(os.readlink(f"/sys/class/net/{name}/master"))))
                except OSError:
                    pass
            time.sleep(0.005)

    threading.Thread(target=watch, daemon=True).start()
    guests = []
    try:
        start_daemon()
        code, body = api("POST", "/api/managed-networks", {
            "name": "guests", "bridge_mode": "existing", "bridge": "vmbr0", "uplink_interface": "wan0", "ipv4_enabled": True, "ipv4_cidr": "10.0.0.1/24",
            "ipv4_pool_start": "10.0.0.100", "ipv4_pool_end": "10.0.0.200", "ipv4_dns_servers": "9.9.9.9", "ipv6_enabled": True,
            "ipv6_parent_interface": "vmbr0", "ipv6_parent_prefix": "fd50:cafe::/48", "ipv6_assignment_mode": "prefix_64", "auto_egress_nat": True})
        check("the managed network", code if code < 300 else (code, body), 200)
        time.sleep(3)

        print("--- guests start", flush=True)
        ct200, ct201, vm202 = Guest(200, "ct", False), Guest(201, "ct", True), Guest(202, "vm", True)
        for item in (ct200, ct201):
            guests.append(item)
            item.start()
            got = item.result()
            served(item, got, 8)
            forwarded(item, got)
        # pve-bridge slower than the debounce of a reload.
        guests.append(vm202)
        vm202.start(script=1.6, step=0.3)
        served(vm202, vm202.result(), 8)
        check("the VM's tap was only in its firewall bridge", sorted(master for name, master in masters if name == "tap202i0"), ["fwbr202i0"])
        check("no reload left issues", re.findall(r"reload left issues.*", log()), [])

        print("--- guests start while a failed reload waits", flush=True)
        # An assignment that cannot work: a link without IPv6.
        sh("ip", "link", "add", "dead0", "type", "dummy")
        no_ipv6("dead0")
        sh("ip", "link", "set", "dead0", "up")
        code, body = api("POST", "/api/ipv6-assignments", {"parent_interface": "vmbr0", "target_interface": "dead0", "parent_prefix": "fd50:cafe::/48", "assigned_prefix": "fd50:cafe:0:ffff::/64", "enabled": True})
        check("an assignment that fails", code if code < 300 else (code, body), 200)
        api("POST", "/api/managed-networks/reload-runtime")
        def backoff():
            """Waits for a reload to fail and the next try to be 20 s off or more."""
            before, delays = len(re.findall("retrying in", log())), []

            def failed_again():
                delays[:] = re.findall(r"retrying in (\S+)", log())[before:]
                return delays and delays[-1] in ("20s", "40s", "1m0s")

            return bool(wait(failed_again, 70)), delays

        check("the backoff is long", backoff(), lambda got: got[0])
        vm203 = Guest(203, "vm", True)
        guests.append(vm203)
        vm203.start(script=0.3, step=0.05)
        served(vm203, vm203.result(), 8)
        check("the backoff is long again", backoff(), lambda got: got[0])
        vm202.stop()
        time.sleep(2)
        vm202.start(script=0.3, step=0.05)
        served(vm202, vm202.result(), 8)
        check("the VMs' taps were only in their firewall bridges", sorted(masters), [("tap202i0", "fwbr202i0"), ("tap203i0", "fwbr203i0")])

        print("--- guests stop", flush=True)
        for item in guests:
            item.stop()
        guests.clear()
        check("their routes go", wait(lambda: not re.search(r"^fd50:cafe:\S+ dev vmbr0", sh("ip", "-6", "route", "show", "proto", "static"), re.M), 15), True)
    finally:
        watching = False
        for item in guests:
            if item.process:
                item.process.kill()
        if daemon and daemon.poll() is None:
            daemon.terminate()
            daemon.wait(60)
        far.kill()
        text = log()
        for what in ("permission denied", "no usable IPv6 link-local", "reattached guest link tap", "reload left issues", "panic"):
            lines = [line for line in text.splitlines() if what in line and "dead0" not in line]
            print(f"log: {len(lines)} x {what!r}" + (f", first: {lines[0][:220]}" if lines else ""))
        sh("umount", "/etc")
        shutil.rmtree(W, ignore_errors=True)
    print(f"RESULT pass={passed} fail={failed}")
    sys.exit(bool(failed))


if __name__ == "__main__":
    command = {"guest": guest, "far": far_side, "qemu": qemu}.get(sys.argv[1] if len(sys.argv) > 1 else "")
    if command:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        command(*sys.argv[2:])
    else:
        main()
