#!/usr/bin/env bash
# BGP Extended Next Hop Encoding (RFC 5549 / RFC 8950) smoke test — advertise an
# IPv4 route with an IPv6 next hop, and install it in the kernel via that IPv6
# gateway (RTA_VIA). Self-contained, rootless.
#
# Like the other bgp-*-smoke.sh scripts it runs inside throwaway `unshare -Urn`
# namespaces and never touches the host's interfaces or uplink. BGP binds TCP 179
# (CAP_NET_BIND_SERVICE, held by the netns-root inside `unshare -Urn`); installing
# an IPv4-via-IPv6 route needs CAP_NET_ADMIN, likewise held there. Per-daemon
# control sockets are Unix sockets under a temp dir, not the network.
#
# Topology: A (AS 65001) <-eBGP-> B (AS 65002, passive), over a dual-stack veth.
# The link carries BOTH IPv4 (10.0.0.0/24, for the BGP TCP session) AND IPv6
# (2001:db8::/64, the advertised next hop). B originates the IPv4 prefix
# 10.99.0.0/24 and, with extended-nexthop negotiated, advertises it in
# MP_REACH_NLRI (AFI IPv4) with its IPv6 next-hop-self. On a directly-connected
# link the speaker sends a 32-octet next hop (global + link-local, RFC 2545), and
# the receiver forwards over the link-local pinned to the ingress interface — so A
# installs the prefix via B's link-local next hop:
#
#     10.99.0.0/24 via inet6 fe80::… dev veth0 proto bgp
#
# NOTE on shell options: the outer `set -euo pipefail` exports SHELLOPTS (incl.
# nounset) into the inner `unshare -Urn bash -c` block; the netns block only writes
# output files and the assertions run in the OUTER shell afterwards.
#
# Usage:  bash scripts/bgp-extended-nexthop-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# A — eBGP, extended-nexthop on, installs received IPv4-via-IPv6 routes.
cat >"$WORK/a.toml" <<EOF
router-id = "10.0.0.1"
[bgp]
enabled             = true
local-as            = 65001
ebgp-require-policy = false
[[bgp.neighbor]]
address          = "10.0.0.2"
remote-as        = 65002
extended-nexthop = true
EOF

# B — originates 10.99.0.0/24, advertises it with its IPv6 next-hop-self.
cat >"$WORK/b.toml" <<EOF
router-id = "10.0.0.2"
[bgp]
enabled             = true
local-as            = 65002
network             = ["10.99.0.0/24"]
next-hop6           = "2001:db8::2"
ebgp-require-policy = false
[[bgp.neighbor]]
address          = "10.0.0.1"
remote-as        = 65001
passive          = true
extended-nexthop = true
EOF

export WREN WORK
smoke_ns bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 40 & BPID=$!
  sleep 0.3
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $BPID
  # Dual-stack the link: IPv4 for the BGP session, IPv6 for the advertised next hop.
  ip addr add 10.0.0.1/24 dev veth0
  ip addr add 2001:db8::1/64 dev veth0
  ip link set veth0 up
  nsenter -t $BPID -n ip addr add 10.0.0.2/24 dev veth1
  nsenter -t $BPID -n ip addr add 2001:db8::2/64 dev veth1
  nsenter -t $BPID -n ip link set veth1 up
  nsenter -t $BPID -n ip link set lo up
  # Let IPv6 DAD settle so 2001:db8::2 is usable as a gateway.
  sleep 2

  nsenter -t $BPID -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
  sleep 8

  "$WREN" --socket "$WORK/a.sock" show bgp >"$WORK/a_bgp.txt" 2>&1 || true
  ip -4 route show proto bgp >"$WORK/a_kernel.txt" 2>&1 || true

  pkill -f "$WORK/a.sock" 2>/dev/null || true
  nsenter -t $BPID -n pkill -f "$WORK/b.sock" 2>/dev/null || true
  kill $BPID 2>/dev/null || true
'

echo "=== A: wren show bgp ==="
cat "$WORK/a_bgp.txt"
echo "=== A: ip -4 route show proto bgp ==="
cat "$WORK/a_kernel.txt"

ok=1
# A learned the IPv4 prefix with an IPv6 next hop in its BGP RIB (the link-local
# next hop the directly-connected speaker advertised, RFC 2545 + RFC 5549).
grep -Eq "10.99.0.0/24 via (2001:db8::2|fe80:)" "$WORK/a_bgp.txt" \
  || { echo "FAIL: A's BGP RIB missing 10.99.0.0/24 via an IPv6 next hop"; ok=0; }
# …and installed it in the kernel via that IPv6 gateway (RTA_VIA → 'via inet6'),
# pinned to the ingress interface for the link-local next hop.
grep -Eq "10.99.0.0/24 via inet6 (2001:db8::2|fe80:[0-9a-f:]+) dev veth0" "$WORK/a_kernel.txt" \
  || { echo "FAIL: A did not install 10.99.0.0/24 via inet6 <gw> dev veth0"; ok=0; }

if [[ $ok -ne 1 ]]; then echo "--- A log ---"; tail -15 "$WORK/a.log"; echo "--- B log ---"; tail -15 "$WORK/b.log"; fi
[[ $ok -eq 1 ]] || exit 1
echo "bgp extended-nexthop (RFC 5549) smoke test: OK"
