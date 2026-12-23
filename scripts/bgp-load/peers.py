#!/usr/bin/env python3
"""The BGP peers of scripts/bgp-load-smoke.sh: they load one wren and check what it does.

usage: peers.py WREN_ADDRESS WREN_PID ROUTES PACK HOLD LIMIT

Four eBGP peers on the addresses after WREN_ADDRESS:

  sender    announces ROUTES /24s, PACK of them to each set of path attributes, and then
            changes every second one and withdraws every fourth
  receiver  takes everything
  stalled   establishes its session and never reads again, but keeps sending KEEPALIVEs
  late      connects once the receiver has everything

Checked, within LIMIT seconds: the receiver and the late peer end up with exactly the
sender's routes, each with the right path; the late peer has all of them before the
End-of-RIB; no session but the stalled one ends, and that one not before the hold time;
wren's KEEPALIVEs keep coming.
"""
import ipaddress
import socket
import struct
import sys
import threading
import time

WREN_AS = 65001
FIRST_ROUTE = 20 << 16  # 20.0.0.0/24
OPEN, UPDATE, NOTIFICATION, KEEPALIVE = 1, 2, 3, 4
TCP_ESTABLISHED = 1

START = time.monotonic()


def say(who, text):
    print(f"{time.monotonic() - START:8.2f}  {who:<9} {text}", flush=True)


def message(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def prefix(route):
    return b"\x18" + (FIRST_ROUTE + route).to_bytes(3, "big")


def routes_in(field):
    """The routes of a Withdrawn Routes or NLRI field that holds /24s only."""
    assert len(field) % 4 == 0 and set(field[::4]) <= {24}, "unexpected prefix"
    for i in range(1, len(field), 4):
        yield int.from_bytes(field[i : i + 3], "big") - FIRST_ROUTE


def as_path(attributes):
    i = 0
    while i < len(attributes):
        flags, kind = attributes[i], attributes[i + 1]
        wide = flags & 0x10
        size = struct.unpack_from("!H" if wide else "!B", attributes, i + 2)[0]
        i += 4 if wide else 3
        if kind == 2:
            assert attributes[i] == 2, "one AS_SEQUENCE"
            return struct.unpack_from(f"!{attributes[i + 1]}I", attributes, i + 2)
        i += size
    return ()


class Peer:
    """One session, read by the thread that calls `run`."""

    def __init__(self, name, asn, address, wren, hold):
        self.name, self.asn, self.address, self.wren = name, asn, address, wren
        self.hold = hold
        self.established = threading.Event()
        self.ended = None  # why, once the session is over
        self.ended_at = None
        self.lock = threading.Lock()
        self.socket = socket.socket()
        self.table = {}  # route -> AS_PATH
        self.longest_silence = 0.0
        self.end_of_rib = None  # how many routes there were
        self.updates = 0

    def send(self, data):
        with self.lock:
            self.socket.sendall(data)

    def connect(self):
        if self.name == "stalled":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.socket.bind((self.address, 0))
        self.socket.connect((self.wren, 179))
        capabilities = b"".join(
            struct.pack("!BB", code, len(value)) + value
            for code, value in [(1, b"\0\1\0\1"), (65, struct.pack("!I", self.asn))]
        )
        parameters = struct.pack("!BB", 2, len(capabilities)) + capabilities
        body = struct.pack("!BHH", 4, self.asn, self.hold)
        body += socket.inet_aton(self.address)
        body += struct.pack("!B", len(parameters)) + parameters
        self.send(message(OPEN, body))

    def keep_alive(self):
        while self.ended is None:
            try:
                self.send(message(KEEPALIVE))
            except OSError:
                return
            time.sleep(self.hold / 3)

    def run(self):
        """Read until the session ends. The stalled peer stops once it is established,
        and waits for wren to close."""
        try:
            self.read()
            while self.ended is None and self.is_up():
                time.sleep(0.1)
        except (OSError, AssertionError) as error:
            self.ended = str(error) or repr(error)
        self.ended = self.ended or "closed by wren"
        self.ended_at = time.monotonic()

    def read(self):
        self.connect()
        buffer, last = b"", time.monotonic()
        while self.ended is None:
            data = self.socket.recv(1 << 20)
            now = time.monotonic()
            self.longest_silence = max(self.longest_silence, now - last)
            last = now
            if not data:
                self.ended = "closed by wren"
            buffer += data
            done = 0
            while self.ended is None and len(buffer) - done >= 19:
                size, kind = struct.unpack_from("!HB", buffer, done + 16)
                assert buffer[done : done + 16] == b"\xff" * 16, "a bad marker"
                assert 19 <= size <= 4096, f"a message of {size} octets"
                if len(buffer) - done < size:
                    break
                self.handle(kind, buffer[done + 19 : done + size])
                done += size
                if self.name == "stalled" and self.established.is_set():
                    return
            buffer = buffer[done:]

    def handle(self, kind, body):
        if kind == OPEN:
            self.send(message(KEEPALIVE))
        elif kind == KEEPALIVE and not self.established.is_set():
            say(self.name, "established")
            self.established.set()
            threading.Thread(target=self.keep_alive, daemon=True).start()
        elif kind == NOTIFICATION:
            self.ended = f"NOTIFICATION {body[0]}/{body[1]}"
        elif kind == UPDATE:
            self.update(body)

    def update(self, body):
        self.updates += 1
        at = 2 + struct.unpack_from("!H", body)[0]
        for route in routes_in(body[2:at]):
            assert route in self.table, "a withdrawal of a route we do not have"
            del self.table[route]
        size = struct.unpack_from("!H", body, at)[0]
        path = as_path(body[at + 2 : at + 2 + size])
        for route in routes_in(body[at + 2 + size :]):
            self.table[route] = path
        if len(body) == 4 and self.end_of_rib is None:
            self.end_of_rib = len(self.table)

    def is_up(self):
        info = self.socket.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)
        return info[0] == TCP_ESTABLISHED


class Load:
    """What the sender announces, and what the others have to end up with."""

    def __init__(self, routes, pack, sender):
        self.routes, self.pack, self.sender = routes, pack, sender

    def path(self, route, version):
        group = route // self.pack
        return (self.sender.asn, 64600 + group % 400, 100000 + group, version)

    def update(self, routes, version):
        path = self.path(routes[0], version)
        segment = struct.pack(f"!BB{len(path)}I", 2, len(path), *path)
        attributes = b"\x40\x01\x01\x00"
        attributes += struct.pack("!BBB", 0x40, 2, len(segment)) + segment
        attributes += b"\x40\x03\x04" + socket.inet_aton(self.sender.address)
        head = struct.pack("!HH", 0, len(attributes))
        return message(UPDATE, head + attributes + b"".join(map(prefix, routes)))

    def groups(self):
        for first in range(0, self.routes, self.pack):
            yield range(first, min(self.routes, first + self.pack))

    def announce(self):
        """The whole table, and changes to it right behind."""
        for group in self.groups():
            self.sender.send(self.update(group, 1))
        say("sender", f"announced {self.routes} routes")
        for group in self.groups():
            changed = [route for route in group if route % 2 == 1]
            if changed:
                self.sender.send(self.update(changed, 2))
            gone = b"".join(prefix(route) for route in group if route % 4 == 0)
            if gone:
                body = struct.pack("!H", len(gone)) + gone + b"\0\0"
                self.sender.send(message(UPDATE, body))
        say("sender", "changed every 2nd route, withdrew every 4th")

    def left(self):
        """How many routes there are in the end."""
        return self.routes - len(range(0, self.routes, 4))

    def is_complete(self, table):
        # Counting is cheap, comparing is not.
        return len(table) == self.left() and all(
            table.get(route) == (WREN_AS, *self.path(route, 1 + route % 2))
            for route in range(self.routes)
            if route % 4
        )


def memory(pid, field):
    with open(f"/proc/{pid}/status", encoding="ascii") as status:
        for line in status:
            if line.startswith(field):
                return int(line.split()[1]) // 1024
    return 0


def main():
    wren, pid = sys.argv[1], int(sys.argv[2])
    routes, pack, hold, limit = map(int, sys.argv[3:7])
    before = memory(pid, "VmRSS")
    address = ipaddress.ip_address(wren)
    sender, receiver, stalled, late = (
        Peer(name, 65002 + i, str(address + 1 + i), wren, hold)
        for i, name in enumerate(["sender", "receiver", "stalled", "late"])
    )
    load = Load(routes, pack, sender)

    def wait(what, condition):
        while not condition():
            for peer in (sender, receiver, late):
                if peer.ended is not None:
                    sys.exit(f"FAIL: the session of {peer.name} ended: {peer.ended}")
            if time.monotonic() - START > limit:
                sys.exit(f"FAIL: not within {limit} s: {what}")
            time.sleep(0.05)

    def start(peer):
        threading.Thread(target=peer.run, daemon=True).start()
        wait(f"{peer.name} is established", peer.established.is_set)
        return time.monotonic()

    def wait_for_table(peer, since):
        wait(f"{peer.name} has all routes", lambda: load.is_complete(peer.table))
        elapsed = time.monotonic() - since
        say(peer.name, f"has all routes after {elapsed:.1f} s, {peer.updates} UPDATEs")

    start(receiver)
    start(stalled)
    began = start(sender)
    threading.Thread(target=load.announce, daemon=True).start()
    wait_for_table(receiver, began)

    connected = start(late)
    wait("late has its End-of-RIB", lambda: late.end_of_rib is not None)
    wait_for_table(late, connected)
    if late.end_of_rib != load.left():
        sys.exit(f"FAIL: End-of-RIB after {late.end_of_rib} of {load.left()} routes")

    wait("stalled is given up", lambda: stalled.ended_at is not None)
    elapsed = stalled.ended_at - began
    say("stalled", f"given up after {elapsed:.1f} s, the hold time is {hold} s")
    if elapsed < hold - 0.5:
        sys.exit("FAIL: stalled was given up before the hold time")

    for peer in (sender, receiver, late):
        say(peer.name, f"longest silence {peer.longest_silence:.1f} s")
        if peer.longest_silence > 2 * hold / 3:
            sys.exit(f"FAIL: no KEEPALIVE for {peer.longest_silence:.1f} s")
    print(
        f"{routes} routes, {pack} to a set of attributes: "
        f"memory {before} MB before, {memory(pid, 'VmRSS')} MB now, "
        f"{memory(pid, 'VmHWM')} MB at most"
    )


main()
