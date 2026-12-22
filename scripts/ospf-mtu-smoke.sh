#!/usr/bin/env bash
# The interface MTU in OSPFv2 and OSPFv3 (RFC 2328 §10.6 / RFC 5340 §A.3.3).
# Database Description packets carry the MTU of the interface they leave on, and a
# router rejects one that names a larger MTU than its own. Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. OSPF uses a raw IPPROTO_OSPF
# (89) socket, which needs CAP_NET_RAW — held by the netns-root inside
# `unshare -Urn`. A small AF_PACKET capture records what is really on the link.
#
# Topology: A (router-id 10.0.0.1) <--OSPFv2 + OSPFv3 point-to-point--> B (10.0.0.2)
# over a veth. B redistributes ROUTES static routes per family, enough that its
# database fills several packets of every type at either MTU.
#
#   * match     — both ends at MTU 9000: v2 and v3 reach Full, every DD says 9000, A
#                 learns every route, no packet is larger than the MTU or a fragment;
#   * mismatch  — A at 1500, B at 9000: v2 and v3 stay in ExStart on A, which logs
#                 one warning per neighbour (not one per packet) naming both MTUs;
#   * raise     — A's MTU is raised to 9000 while the daemon runs: the same two
#                 adjacencies reach Full without a restart;
#   * ignore    — A at 1500, B at 9000, `mtu-ignore = true` on A: Full, no warning;
#   * small     — both ends at MTU 1500: as `match`, with 1500.
#
# Usage:  bash scripts/ospf-mtu-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ROUTES=600

# config FILE ROUTER-ID INTERFACE [MTU-IGNORE-LINE]
config() {
  cat >"$1" <<EOF
router-id = "$2"
[ospf]
enabled = true
interfaces = ["$3"]
network-type = "point-to-point"
hello-interval = 2
dead-interval = 20
redistribute-static = true
${4:-}
[ospf3]
enabled = true
interfaces = ["$3"]
network-type = "point-to-point"
redistribute-static = true
${4:-}
EOF
}
config "$WORK/a.toml" 10.0.0.1 veth0
config "$WORK/a-ignore.toml" 10.0.0.1 veth0 "mtu-ignore = true"
config "$WORK/b.toml" 10.0.0.2 veth1
config "$WORK/b-few.toml" 10.0.0.2 veth1
for ((i = 0; i < ROUTES; i++)); do
  printf '[[static]]\nprefix = "10.%d.%d.0/24"\nvia = "10.0.0.9"\n' $((100 + i / 256)) $((i % 256))
  printf '[[static]]\nprefix = "2001:db8:%x::/48"\nvia = "2001:db8:ffff::9"\n' "$i"
done >>"$WORK/b.toml"

# Capture OSPF on an interface and rewrite FILE with a summary after every packet:
# the MTUs each sender put in its DDs, the largest IP packet, and IP fragments.
cat >"$WORK/capture.py" <<'PY'
import os, socket, struct, sys

iface, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
s.bind((iface, 0))
stats = {f: {"mtu": {}, "largest": 0, "fragments": 0} for f in ("v2", "v3")}

def write():
    with open(out + ".tmp", "w") as f:
        for fam, st in stats.items():
            mtus = " ".join(f"{side}={m}" for side, seen in sorted(st["mtu"].items()) for m in sorted(seen))
            f.write(f"{fam} dd-mtu {mtus or 'none'}\n")
            f.write(f"{fam} largest {st['largest']}\n{fam} fragments {st['fragments']}\n")
    os.replace(out + ".tmp", out)

write()
while True:
    data, addr = s.recvfrom(1 << 17)
    side = "sent" if addr[2] == socket.PACKET_OUTGOING else "received"
    if addr[1] == 0x0800 and data[9] == 89:
        fam, size = "v2", struct.unpack("!H", data[2:4])[0]
        frag = struct.unpack("!H", data[6:8])[0]
        fragment, first = bool(frag & 0x3FFF), not frag & 0x1FFF
        ospf, at = data[(data[0] & 15) * 4:], 24
    elif addr[1] == 0x86DD and data[6] in (89, 44):
        fam, size = "v3", 40 + struct.unpack("!H", data[4:6])[0]
        fragment = data[6] == 44
        if fragment and data[40] != 89:
            continue
        first = not fragment or not struct.unpack("!H", data[42:44])[0] & 0xFFF8
        ospf, at = data[48 if fragment else 40:], 20
    else:
        continue
    st = stats[fam]
    st["largest"] = max(st["largest"], size)
    st["fragments"] += fragment
    if first and ospf[1] == 2:
        st["mtu"].setdefault(side, set()).add(struct.unpack("!H", ospf[at:at + 2])[0])
    write()
PY

export WREN WORK ROUTES
smoke_ns bash -c '
  set -e
  ip link set lo up
  unshare -n -- sleep infinity & BPID=$!
  until [[ "$(readlink /proc/$BPID/ns/net)" != "$(readlink /proc/self/ns/net)" ]]; do sleep 0.05; done
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $BPID
  in_b() { nsenter -t $BPID -n "$@"; }
  sysctl -qw net.ipv6.conf.veth0.accept_dad=0
  in_b sysctl -qw net.ipv6.conf.veth1.accept_dad=0
  ip addr add 10.0.0.1/24 dev veth0; ip link set veth0 up
  in_b ip addr add 10.0.0.2/24 dev veth1; in_b ip link set veth1 up; in_b ip link set lo up
  # Next hops for the static routes, off the OSPF link.
  in_b ip link add stub0 type dummy; in_b ip link set stub0 up
  in_b ip addr add 2001:db8:ffff::1/64 dev stub0 nodad
  sleep 1
  ok=1
  fail() { echo "FAIL: $*"; ok=0; }

  show() { "$WREN" --socket "$WORK/$tag-$1.sock" show "$2" neighbors 2>&1 || true; }
  is_state() { show "$1" "$2" | grep -q "state $3\$"; }
  full() { is_state a ospf Full && is_state a ospf3 Full && is_state b ospf Full && is_state b ospf3 Full; }
  routes() { ip "$1" route show proto ospf | grep -c "$2" || true; }
  all_routes() {
    [[ "$(routes -4 "^10\.10[0-9]\.")" -eq $ROUTES && "$(routes -6 "^2001:db8:")" -ge $ROUTES ]]
  }
  await() { # SECONDS COMMAND...
    local end=$((SECONDS + $1)); shift
    until "$@"; do ((SECONDS < end)) || return 1; sleep 0.5; done
  }
  start() { # TAG A-CONFIG B-CONFIG A-MTU B-MTU
    tag="$1"
    echo "=== $tag: A at MTU $4, B at MTU $5 ==="
    ip link set veth0 mtu "$4"; in_b ip link set veth1 mtu "$5"
    python3 "$WORK/capture.py" veth0 "$WORK/$tag.cap" & CAP=$!
    # Not through in_b: `$!` has to be the daemon, not a subshell around it.
    nsenter -t $BPID -n "$WREN" --config "$WORK/$3" --backend kernel --socket "$WORK/$tag-b.sock" >"$WORK/$tag-b.log" 2>&1 & B=$!
    "$WREN" --config "$WORK/$2" --backend kernel --socket "$WORK/$tag-a.sock" >"$WORK/$tag-a.log" 2>&1 & A=$!
  }
  stop() {
    kill $A $B $CAP 2>/dev/null || true; wait $A $B $CAP 2>/dev/null || true
    ip route flush proto ospf; ip -6 route flush proto ospf
    in_b ip route flush proto static; in_b ip -6 route flush proto static
    sed -i -r "s/\x1b\[[0-9;]*m//g" "$WORK/$tag-a.log" "$WORK/$tag-b.log"
    show_cap
  }
  show_cap() { sed "s/^/  on the wire: /" "$WORK/$tag.cap"; }
  warnings() { grep -c "WARN.*$1.*MTU" "$WORK/$tag-a.log" || true; }
  converges() { # MTU
    await 60 full || fail "$tag: not Full on both ends (v2: $(show a ospf); v3: $(show a ospf3))"
    await 30 all_routes || fail "$tag: A has $(routes -4 "^10\.10[0-9]\.") v2 and $(routes -6 "^2001:db8:") v3 routes, expected $ROUTES"
    stop
    for v in v2 v3; do
      grep -qx "$v dd-mtu received=$1 sent=$1" "$WORK/$tag.cap" || fail "$tag: $v DDs do not carry MTU $1"
      grep -qx "$v fragments 0" "$WORK/$tag.cap" || fail "$tag: $v packets were fragmented"
      size=$(sed -n "s/^$v largest //p" "$WORK/$tag.cap")
      # Larger than half the MTU: the packets are filled, not merely small.
      ((size <= $1 && size > $1 / 2)) || fail "$tag: largest $v packet is $size bytes at MTU $1"
    done
    [[ "$(warnings "")" -eq 0 ]] || fail "$tag: an MTU warning with equal MTUs"
  }

  start match a.toml b.toml 9000 9000
  converges 9000

  start mismatch a.toml b.toml 1500 9000
  await 40 is_state a ospf ExStart || fail "mismatch: v2 never reached ExStart on A"
  await 40 is_state a ospf3 ExStart || fail "mismatch: v3 never reached ExStart on A"
  sleep 8 # several DD retransmissions, one a second
  is_state a ospf ExStart || fail "mismatch: v2 left ExStart on A: $(show a ospf)"
  is_state a ospf3 ExStart || fail "mismatch: v3 left ExStart on A: $(show a ospf3)"
  show a ospf; show a ospf3
  cp "$WORK/mismatch-a.log" "$WORK/mismatch-a.first"
  sed -i -r "s/\x1b\[[0-9;]*m//g" "$WORK/mismatch-a.first"
  grep "WARN.*MTU" "$WORK/mismatch-a.first" || true
  for v in OSPFv2 OSPFv3; do
    n=$(grep -c "WARN.*$v.*MTU.*neighbor_mtu=9000.*interface_mtu=1500" "$WORK/mismatch-a.first" || true)
    [[ "$n" -eq 1 ]] || fail "mismatch: $n $v warnings naming both MTUs on A, expected 1"
  done

  echo "=== raise: A to MTU 9000, daemons still running ==="
  ip link set veth0 mtu 9000
  await 40 full || fail "raise: not Full after the MTU was raised (v2: $(show a ospf); v3: $(show a ospf3))"
  await 30 all_routes || fail "raise: routes missing on A"
  stop
  grep "MTU changed" "$WORK/mismatch-a.log" || fail "raise: the MTU change was not logged"

  start ignore a-ignore.toml b-few.toml 1500 9000
  await 60 full || fail "ignore: not Full with mtu-ignore (v2: $(show a ospf); v3: $(show a ospf3))"
  stop
  [[ "$(warnings "")" -eq 0 ]] || fail "ignore: an MTU warning with mtu-ignore"

  start small a.toml b.toml 1500 1500
  converges 1500

  if [[ $ok -ne 1 ]]; then
    for f in "$WORK"/*.log; do echo "--- ${f##*/} (tail) ---"; tail -n 25 "$f" | cut -c1-300; done
  fi
  exit $((ok == 1 ? 0 : 1))
'
echo "ospf interface MTU smoke test: OK"
