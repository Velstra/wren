#!/usr/bin/env python3
"""The peer of scripts/bgp-bad-update-smoke.sh: it replaces good routes with bad ones.

usage: peer.py WREN_ADDRESS OWN_ADDRESS WREN_BINARY CONTROL_SOCKET

One eBGP session with the families IPv4 and IPv6 unicast, IPv4 with an IPv6 next hop,
EVPN and VPN-IPv4. Each step announces a route, checks with `wren show` that wren has it,
sends an UPDATE wren must not use for the same route, and checks that the route is gone
and the session is not, or that both are where the routes in the UPDATE cannot be read. A
graceful restart in between checks which routes are flushed.
"""
import socket
import struct
import subprocess
import sys
import threading
import time

WREN, OWN, BINARY, CONTROL = sys.argv[1:5]
AS = 65002
OPEN, UPDATE, NOTIFICATION, KEEPALIVE = 1, 2, 3, 4
IPV4, IPV6, L2VPN = 1, 2, 25
UNICAST, EVPN, VPN = 1, 70, 128
FAMILIES = [(IPV4, UNICAST), (IPV6, UNICAST), (L2VPN, EVPN), (IPV4, VPN)]
TIMEOUT = 10

RD = b"\x00\x01" + socket.inet_aton(OWN) + b"\x00\x01"
V4 = socket.inet_aton(OWN)
V6 = socket.inet_pton(socket.AF_INET6, "2001:db8::2")

ORIGIN = b"\x40\x01\x01\x00"
AS_PATH = b"\x40\x02\x06\x02\x01" + struct.pack("!I", AS)
PATH = ORIGIN + AS_PATH
SHORT_MED = b"\x80\x04\x03\x00\x00\x00"  # three octets instead of four
LONG_ATOMIC_AGGREGATE = b"\x40\x06\x01\x00"  # discarded, without harm to the routes


def label(value):
    return struct.pack("!I", value << 4 | 1)[1:]


def evpn_mac(vni, esi):
    """A type-2 route (RFC 7432 §7.2)."""
    body = RD + bytes([esi] * 10) + b"\0\0\0\0" + b"\x30\x02\x00\x00\x00\x00\x07"
    body += b"\x00" + vni.to_bytes(3, "big")
    return bytes([2, len(body)]) + body


class Family:
    """One kind of route, and how `wren show` lists it."""

    def __init__(self, name, show, text, family, next_hop, bad_next_hop, nlri):
        self.name, self.show, self.text = name, show, text
        self.family, self.nlri = struct.pack("!HB", *family), nlri
        self.next_hop, self.bad_next_hop = next_hop, bad_next_hop

    def reach(self, next_hop=None, nlri=None):
        next_hop = next_hop or self.next_hop
        value = self.family + bytes([len(next_hop)]) + next_hop + b"\0"
        value += nlri or self.nlri
        return b"\x80\x0e" + bytes([len(value)]) + value

    def unreach(self, nlri=None):
        value = self.family + (self.nlri if nlri is None else nlri)
        return b"\x80\x0f" + bytes([len(value)]) + value

    def is_there(self):
        command = [BINARY, "--socket", CONTROL, "show", "bgp", *self.show]
        shown = subprocess.run(command, capture_output=True, text=True, check=True)
        return self.text in shown.stdout


V4_IN_MP = Family(
    "IPv4 over IPv6", [], "10.8.0.0/16", (IPV4, UNICAST), V6, V6[:5], b"\x10\x0a\x08"
)
V6_UNICAST = Family(
    "IPv6", [], "2001:db8:8::/48", (IPV6, UNICAST), V6, V4, b"\x30\x20\x01\x0d\xb8\0\x08"
)
EVPN_MAC = Family(
    "EVPN", ["evpn"], "02:00:00:00:00:07", (L2VPN, EVPN), V4, V4 + b"\0", evpn_mac(100, 1)
)
VPNV4 = Family(
    "VPN-IPv4",
    ["vpnv4"],
    "10.9.0.0/16",
    (IPV4, VPN),
    bytes(8) + V4,
    V4,
    bytes([24 + 64 + 16]) + label(100) + RD + b"\x0a\x09",
)
ALL = [V4_IN_MP, V6_UNICAST, EVPN_MAC, VPNV4]


def message(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


class Session:
    """An established session. A thread keeps it alive and notices its end."""

    def __init__(self):
        self.ended = None
        self.established = threading.Event()
        self.socket = socket.socket()
        self.socket.bind((OWN, 0))
        self.socket.connect((WREN, 179))
        restart = struct.pack("!H", 120)
        restart += b"".join(struct.pack("!HBB", *f, 0x80) for f in FAMILIES)
        capabilities = [(1, struct.pack("!HBB", afi, 0, safi)) for afi, safi in FAMILIES]
        capabilities += [
            (5, struct.pack("!HHH", IPV4, UNICAST, IPV6)),
            (64, restart),
            (65, struct.pack("!I", AS)),
        ]
        capabilities = b"".join(
            struct.pack("!BB", code, len(value)) + value for code, value in capabilities
        )
        parameters = struct.pack("!BB", 2, len(capabilities)) + capabilities
        body = struct.pack("!BHH", 4, AS, 90) + V4
        body += struct.pack("!B", len(parameters)) + parameters
        self.socket.sendall(message(OPEN, body))
        threading.Thread(target=self.read, daemon=True).start()
        if not self.established.wait(TIMEOUT):
            sys.exit(f"FAIL: no session: {self.ended}")

    def read(self):
        stream = self.socket.makefile("rb")
        while header := stream.read(19):
            size, kind = struct.unpack("!HB", header[16:])
            body = stream.read(size - 19)
            if kind == OPEN:
                self.socket.sendall(message(KEEPALIVE))
            elif kind == KEEPALIVE:
                self.established.set()
            elif kind == NOTIFICATION:
                self.ended = f"NOTIFICATION {body[0]}/{body[1]}"
        self.ended = self.ended or "closed by wren"

    def update(self, attributes=b"", nlri=b""):
        head = struct.pack("!HH", 0, len(attributes))
        self.socket.sendall(message(UPDATE, head + attributes + nlri))

    def expect(self, what, family, there):
        deadline = time.monotonic() + TIMEOUT
        while family.is_there() != there:
            if self.ended:
                sys.exit(f"FAIL: {what}: the session ended: {self.ended}")
            if time.monotonic() > deadline:
                state = "missing" if there else "still there"
                sys.exit(f"FAIL: {what}: the {family.name} route is {state}")
            time.sleep(0.05)
        if self.ended:
            sys.exit(f"FAIL: {what}: the session ended: {self.ended}")
        print(f"ok: {what}", flush=True)


def replace(session):
    """Every way to replace a good route with one wren may not use."""
    for family in ALL:
        good = family.reach()
        for what, bad in [
            ("a malformed MED behind the routes", good + PATH + SHORT_MED),
            ("a malformed MED before the routes", SHORT_MED + PATH + good),
            ("no ORIGIN and no AS_PATH", good),
        ]:
            session.update(good + PATH)
            session.expect(f"{family.name}: announced", family, True)
            session.update(bad)
            session.expect(f"{family.name}: {what}: withdrawn", family, False)
        session.update(good + PATH)
        session.expect(f"{family.name}: announced", family, True)
        other = V6_UNICAST if family is V4_IN_MP else V4_IN_MP
        session.update(SHORT_MED + family.unreach() + other.reach() + PATH)
        what = f"{family.name}: a withdrawal beside a malformed MED"
        session.expect(what, family, False)

    session.update(V4_IN_MP.reach(V4) + PATH)
    session.expect("IPv4 in MP_REACH_NLRI with an IPv4 next hop", V4_IN_MP, True)
    session.update(V4_IN_MP.unreach())
    session.expect("and its withdrawal", V4_IN_MP, False)

    session.update(EVPN_MAC.reach() + PATH)
    session.expect("EVPN: announced", EVPN_MAC, True)
    session.update(EVPN_MAC.unreach(evpn_mac(0, 0)))
    session.expect("EVPN: withdrawn without its label and ESI", EVPN_MAC, False)


def reset():
    """What leaves open which routes are meant ends the session, and none of the peer's
    routes stays, although it announced a graceful restart."""
    for family in ALL:
        good = family.reach()
        cut_off = family.reach(nlri=family.nlri[:-1])
        for what, bad, error in [
            ("an unusable next hop", family.reach(family.bad_next_hop) + PATH, "3/9"),
            ("a route that is cut off", cut_off + PATH, "3/9"),
            ("a withdrawal that is cut off", family.unreach(family.nlri[:-1]), "3/9"),
            ("MP_REACH_NLRI twice", good + good + PATH, "3/1"),
            ("only a withdrawal and a malformed MED", family.unreach() + SHORT_MED, "3/1"),
        ]:
            session = Session()
            session.update(good + PATH)
            session.expect(f"{family.name}: announced", family, True)
            session.update(bad)
            deadline = time.monotonic() + TIMEOUT
            while not session.ended or family.is_there():
                if time.monotonic() > deadline:
                    sys.exit(f"FAIL: {family.name}: {what}: {session.ended}, or a route stays")
                time.sleep(0.05)
            if session.ended != f"NOTIFICATION {error}":
                sys.exit(f"FAIL: {family.name}: {what}: {session.ended}, not {error}")
            print(f"ok: {family.name}: {what}: NOTIFICATION {error}", flush=True)


def restart(session):
    """A graceful restart: what is announced again stays, the rest goes at the
    End-of-RIB of its family, and a malformed UPDATE is no End-of-RIB."""
    kept, lost = V4_IN_MP, V6_UNICAST
    other = Family(
        "IPv4 over IPv6", [], "10.6.0.0/16", (IPV4, UNICAST), V6, V6, b"\x10\x0a\x06"
    )
    for family in (kept, lost, other):
        session.update(family.reach() + PATH)
        session.expect("announced before the restart", family, True)
    session.socket.shutdown(socket.SHUT_RDWR)
    time.sleep(1)
    session = Session()
    session.update(kept.reach() + PATH)
    session.update(LONG_ATOMIC_AGGREGATE)
    # The next UPDATE overtakes nothing: once its route is there, wren has read all.
    session.update(EVPN_MAC.reach() + PATH)
    session.expect("announced after a malformed UPDATE", EVPN_MAC, True)
    session.expect("not announced again, before the End-of-RIB", other, True)
    session.update()
    session.expect("not announced again, after the End-of-RIB", other, False)
    session.expect("announced again", kept, True)
    session.expect("of a family without an End-of-RIB yet", lost, True)
    session.update(lost.unreach(b""))
    session.expect("of the other family, after its End-of-RIB", lost, False)
    session.socket.shutdown(socket.SHUT_RDWR)
    time.sleep(1)


first = Session()
replace(first)
restart(first)
reset()
