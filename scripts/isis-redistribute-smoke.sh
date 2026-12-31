#!/usr/bin/env bash
# IS-IS redistribution smoke test — the router pushes RIB best-path routes into
# IS-IS, which advertises them as IP/IPv6 reachability in its own LSP. This is
# also the first end-to-end exercise of the IS-IS runner. Self-contained, rootless.
#
# Like the other *-redistribute-smoke.sh scripts it runs inside throwaway
# `unshare -Urn` namespaces and never touches the host's interfaces or uplink.
# IS-IS uses an AF_PACKET (802.2 LLC) socket per interface, which needs
# CAP_NET_RAW — held by the netns-root inside `unshare -Urn`.
#
# Topology: A <--IS-IS (point-to-point, L1L2)--> B over a veth. A has a *static*
# IPv6 route 2001:db8:99::/64 in its RIB. Two phases prove redistribution carries
# it:
#   * phase 1 — A has NO `redistribute`: B must NOT learn 2001:db8:99::/64;
#   * phase 2 — A has `redistribute = ["static"]`: B must learn 2001:db8:99::/64
#     over IS-IS and install it `proto isis`. It must also install 400 more prefixes.
#
# (An IPv6 static is used so B installs it via the neighbour's global IPv6 next
# hop. IS-IS carries IPv4 reachability too, but a v4 route via a v6 next hop needs
# the RTA_VIA support that wren-netlink does not have yet.)
#
# Usage:  bash scripts/isis-redistribute-smoke.sh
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

# B is identical across both phases: plain IS-IS (p2p) on the link.
cat >"$WORK/b.toml" <<EOF
router-id = "10.0.0.2"
[isis]
enabled = true
interfaces = ["veth1"]
system-id = "0000.0000.0002"
network-type = "point-to-point"
hello-interval = 3
EOF

# A phase 1: a static IPv6 route, but no redistribution.
cat >"$WORK/a1.toml" <<EOF
router-id = "10.0.0.1"
[[static]]
prefix = "2001:db8:99::/64"
via    = "2001:db8::2"
[isis]
enabled = true
interfaces = ["veth0"]
system-id = "0000.0000.0001"
network-type = "point-to-point"
hello-interval = 3
EOF

# A phase 2: the same static, now redistributed into IS-IS.
cat >"$WORK/a2.toml" <<EOF
router-id = "10.0.0.1"
[[static]]
prefix = "2001:db8:99::/64"
via    = "2001:db8::2"
[isis]
enabled      = true
interfaces   = ["veth0"]
system-id    = "0000.0000.0001"
network-type = "point-to-point"
hello-interval = 3
redistribute = ["static"]
EOF
# One TLV holds 18 of these prefixes and one LSP about 100, so 400 prefixes need
# several fragments of the LSP.
for i in $(seq 1 400); do
  printf '[[static]]\nprefix = "2001:db8:a%03d::/64"\nvia = "2001:db8::2"\n' "$i"
done >>"$WORK/a2.toml"

export WREN WORK
smoke_ns bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 120 & BPID=$!
  sleep 0.3
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $BPID
  ip addr add 2001:db8::1/64 dev veth0; ip link set veth0 up
  nsenter -t $BPID -n ip addr add 2001:db8::2/64 dev veth1
  nsenter -t $BPID -n ip link set veth1 up
  nsenter -t $BPID -n ip link set lo up
  # Let DAD settle so the global + link-local addresses are usable.
  sleep 2

  run_phase() {
    acfg="$1"; label="$2"
    nsenter -t $BPID -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
    "$WREN" --config "$acfg" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
    # IS-IS forms an adjacency over a few Hellos, then floods its LSP; allow time.
    sleep 22
    echo "=== phase $label: wren show routes isis (on B) ==="
    nsenter -t $BPID -n "$WREN" --socket "$WORK/b.sock" show routes isis || true
    echo "=== phase $label: ip -6 route proto isis (on B) ==="
    nsenter -t $BPID -n ip -6 route show proto isis || true
    pkill -f "$WORK/a.sock" 2>/dev/null || true
    nsenter -t $BPID -n pkill -f "$WORK/b.sock" 2>/dev/null || true
    sleep 1
  }

  ok=1

  # Phase 1: no redistribution — B must not see the static.
  run_phase "$WORK/a1.toml" "1 (no redistribute)" > "$WORK/p1.out" 2>&1
  cat "$WORK/p1.out"
  if grep -q "2001:db8:99::/64" "$WORK/p1.out"; then
    echo "FAIL: B learned 2001:db8:99::/64 without redistribution"; ok=0
  fi

  # Phase 2: redistribute static — B must learn and install it proto isis.
  run_phase "$WORK/a2.toml" "2 (redistribute static)" > "$WORK/p2.out" 2>&1
  cat "$WORK/p2.out"
  grep -q "2001:db8:99::/64" "$WORK/p2.out"                 || { echo "FAIL: B missing redistributed route"; ok=0; }
  grep -q "2001:db8:99::/64 via fe80::[0-9a-f:]* dev" "$WORK/p2.out" || { echo "FAIL: route not installed proto isis on B"; ok=0; }
  # Count only the kernel routes. The output of wren has "proto isis" before the metric.
  n=$(grep -c "2001:db8:a[0-9]*::/64 via fe80::[0-9a-f:]* dev veth1 metric" "$WORK/p2.out" || true)
  [[ "$n" == 400 ]] || { echo "FAIL: B installed $n of the 400 other prefixes"; ok=0; }

  if [[ $ok -ne 1 ]]; then echo "--- A log ---"; cat "$WORK/a.log"; echo "--- B log ---"; cat "$WORK/b.log"; fi
  kill $BPID 2>/dev/null || true
  exit $(( ok == 1 ? 0 : 1 ))
'
echo "isis redistribute smoke test: OK"
