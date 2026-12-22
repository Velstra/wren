#!/usr/bin/env bash
# BFD single-hop receive checks (RFC 5881 §5, §9) smoke test — a Control packet that
# did not arrive with TTL / Hop Limit 255, or not on the interface its peer is connected
# to, must not touch the session. Self-contained, rootless.
#
# Topology: A (10.0.0.1, 2001:db8::1) <--veth--> B (10.0.0.2, 2001:db8::2), one BFD
# session per address family for a BGP neighbour each. A second link leads from A to C,
# which sends with B's address. A VRF on A reuses the same addresses with a longer prefix,
# which must not make A expect B there. D is on its link and sends with B's address too.
# `udp_l3mdev_accept` is set, so its packets reach the daemon and the daemon has to tell.
#
# Forged packets say Down and carry A's discriminator, so the session falls if A takes
# one of them:
#   1. from B with TTL 254 and with Hop Limit 254, as if through one router;
#   2. from C with TTL 255, on the wrong interface;
#   3. from D with TTL 255, in another VRF;
#   4. from B with 255 on the right link: the control, which must take it down.
#
# Usage:  bash scripts/bfd-ttl-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"

if [[ "$WREN" == "$REPO/target/debug/wren" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# config ROUTER-ID AS PEER-AS PEER4 PEER6
config() {
  cat <<EOF
router-id = "$1"
[bgp]
enabled             = true
local-as            = $2
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "$4"
remote-as = $3
bfd       = true
[[bgp.neighbor]]
address   = "$5"
remote-as = $3
bfd       = true
EOF
}
config 10.0.0.1 65001 65002 10.0.0.2 2001:db8::2 >"$WORK/a.toml"
config 10.0.0.2 65002 65001 10.0.0.1 2001:db8::1 >"$WORK/b.toml"

# forge.py SRC DST TTL YOUR-DISCRIMINATOR: ten Control packets with state Down.
cat >"$WORK/forge.py" <<'EOF'
import socket, struct, sys, time
src, dst, ttl, discr = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
v6 = ":" in dst
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
if v6:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
else:
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
s.bind((src, 0))
packet = struct.pack(">BBBBIIIII", 0x20, 1 << 6, 3, 24, 0x666, discr, 1000000, 300000, 0)
for _ in range(10):
    s.sendto(packet, (dst, 3784))
    time.sleep(0.02)
EOF

export WREN WORK
smoke_ns --timeout 90 bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 80 & B=$!
  setsid unshare -n -- sleep 80 & C=$!
  setsid unshare -n -- sleep 80 & D=$!
  sleep 0.3
  # Loose, so that C`s packets reach the socket and the daemon has to tell.
  sysctl -wq net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  sysctl -wq net.ipv4.udp_l3mdev_accept=1
  ip link add veth0 type veth peer name veth1; ip link set veth1 netns $B
  ip link add veth2 type veth peer name veth3; ip link set veth3 netns $C
  ip addr add 10.0.0.1/24 dev veth0; ip addr add 2001:db8::1/64 dev veth0 nodad
  ip addr add 10.1.0.1/24 dev veth2; ip link set veth0 up; ip link set veth2 up
  ip link add red type vrf table 100; ip link set red up
  ip link add veth4 type veth peer name veth5; ip link set veth4 master red
  ip addr add 10.0.0.3/28 dev veth4; ip addr add 2001:db8::3/112 dev veth4 nodad
  ip link set veth4 up; ip link set veth5 netns $D
  nsenter -t $D -n sh -c "ip link set lo up; ip addr add 10.0.0.2/28 dev veth5; ip link set veth5 up"
  nsenter -t $B -n sh -c "ip link set lo up; ip addr add 10.0.0.2/24 dev veth1
    ip addr add 2001:db8::2/64 dev veth1 nodad; ip link set veth1 up"
  nsenter -t $C -n sh -c "ip link set lo up; ip addr add 10.1.0.2/24 dev veth3
    ip addr add 10.0.0.2/32 dev lo; ip link set veth3 up
    ip route add 10.0.0.1/32 via 10.1.0.1"

  nsenter -t $B -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &

  bfd_a() { "$WREN" --socket "$WORK/a.sock" show bfd 2>/dev/null || true; }
  discr() { bfd_a | awk -v p="$1" "\$1 == p { print \$3 }"; }
  downs() { grep -cE "BFD detection time expired|BFD session state change.*\"Down\"[^\"]*\$" "$WORK/a.log" || true; }
  # forge NAME NETNS-PID SRC DST TTL PEER — the session falls or it does not.
  forge() {
    local before; before=$(downs)
    nsenter -t "$2" -n python3 "$WORK/forge.py" "$3" "$4" "$5" "$(discr "$6")"
    sleep 0.3
    echo "$1=$(( $(downs) > before ? 1 : 0 ))" >>"$WORK/result.txt"
  }

  up=0
  for _ in $(seq 1 100); do
    if [[ $(bfd_a | grep -cE " Up ") -eq 2 ]]; then up=1; break; fi
    sleep 0.2
  done
  echo "up=$up" >"$WORK/result.txt"
  sleep 1
  forge ttl4 $B 10.0.0.2 10.0.0.1 254 10.0.0.2
  forge ttl6 $B 2001:db8::2 2001:db8::1 254 2001:db8::2
  forge link $C 10.0.0.2 10.0.0.1 255 10.0.0.2
  forge vrf $D 10.0.0.2 10.0.0.3 255 10.0.0.2
  bfd_a | tee "$WORK/bfd.out"
  grep -c "BFD packet discarded" "$WORK/a.log" >"$WORK/logged.txt" || true
  forge control $B 10.0.0.2 10.0.0.1 255 10.0.0.2
  kill $B $C $D 2>/dev/null || true
'

echo "=== checks ==="
ok=1
check() { if eval "$2"; then echo "OK: $1"; else echo "FAIL: $1"; ok=0; fi; }
has() { grep -qx "$1" "$WORK/result.txt"; }
check "both came Up despite a longer prefix in a VRF"  "has up=1"
check "TTL 254 leaves the IPv4 session alone"          "has ttl4=0"
check "Hop Limit 254 leaves the IPv6 session alone"    "has ttl6=0"
check "another interface leaves the session alone"     "has link=0"
check "another VRF leaves the session alone"           "has vrf=0"
check "the same packet with 255 on the link counts"    "has control=1"
check "show bfd counts every one of them" \
  "grep -q 'discarded packets: 20 with a TTL other than 255, 20 on another interface' '$WORK/bfd.out'"
check "the log has one line for all 40"                "[[ \$(cat '$WORK/logged.txt') == 1 ]]"

[[ $ok -eq 1 ]] || { echo "--- A ---"; tail -20 "$WORK/a.log"; }
[[ $ok -eq 1 ]] && echo "BFD TTL smoke test: OK"
exit $(( ok == 1 ? 0 : 1 ))
