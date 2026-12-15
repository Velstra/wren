#!/usr/bin/env bash
# OSPFv3 + BFD (RFC 5880 / RFC 5882) smoke test — a BFD session drives sub-second
# OSPFv3 adjacency teardown, far faster than the dead interval. Self-contained,
# rootless.
#
# The IPv6 sibling of scripts/ospf-bfd-smoke.sh. OSPFv3 neighbours are identified by
# their IPv6 **link-local** address, so this exercises Wren's dual-stack BFD engine:
# the session runs over IPv6 (UDP [::]:3784, hop limit 255) and is keyed by the
# neighbour's link-local address plus the interface scope.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces and
# never touches the host's interfaces or uplink. OSPFv3 uses a raw IPPROTO_OSPFIGP
# (89) IPv6 socket and BFD a UDP socket; both work as the netns-root inside
# `unshare -Urn` (which grants CAP_NET_RAW). Per-daemon control sockets live under a
# temp dir.
#
# Topology: A (router-id 10.0.0.1) <--OSPFv3 point-to-point--> B (10.0.0.2) over a
# veth, area 0.0.0.0, both with `[ospf3] bfd = true` and `[bfd]` at 200 ms ×3
# (Detection Time ~600 ms) against the OSPFv3 dead interval (40 s).
#
# The test:
#   1. brings the adjacency to Full and the BFD session Up on A;
#   2. silently blackholes the path by downing B's interface (B's Hellos stop, but
#      no signal reaches A — only BFD, not the slow dead-interval, can notice fast);
#   3. asserts A's neighbour leaves Full in well under a second — far faster than the
#      40 s dead interval ever would.
#
# Usage:  bash scripts/ospf3-bfd-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

echo "building wren (debug) ..."
(cd "$REPO" && cargo build -p wren-daemon)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat >"$WORK/a.toml" <<EOF
router-id = "10.0.0.1"
[bfd]
min-tx      = 200
min-rx      = 200
detect-mult = 3
[ospf3]
enabled = true
interfaces = ["veth0"]
network-type = "point-to-point"
bfd = true
EOF

cat >"$WORK/b.toml" <<EOF
router-id = "10.0.0.2"
[bfd]
min-tx      = 200
min-rx      = 200
detect-mult = 3
[ospf3]
enabled = true
interfaces = ["veth1"]
network-type = "point-to-point"
bfd = true
EOF

export WREN WORK
smoke_ns --timeout 120 bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 110 & BPID=$!
  sleep 0.3
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $BPID
  ip addr add 2001:db8::1/64 dev veth0; ip link set veth0 up
  nsenter -t $BPID -n ip addr add 2001:db8::2/64 dev veth1
  nsenter -t $BPID -n ip link set veth1 up
  nsenter -t $BPID -n ip link set lo up

  # Let the link-local addresses finish duplicate-address detection.
  sleep 2

  nsenter -t $BPID -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &

  nbr_a() { "$WREN" --socket "$WORK/a.sock" show ospf3 neighbors 2>/dev/null || true; }
  bfd_a() { "$WREN" --socket "$WORK/a.sock" show bfd 2>/dev/null || true; }

  # Phase 1 — wait (up to ~50s) for the adjacency to reach Full AND BFD to come Up.
  up=0
  for _ in $(seq 1 250); do
    if nbr_a | grep -q "10.0.0.2.*state Full" && bfd_a | grep -qE "fe80.* Up"; then
      up=1; break
    fi
    sleep 0.2
  done
  echo "=== A: show ospf3 neighbors (converged) ==="; nbr_a
  echo "=== A: show bfd (converged) ==="; bfd_a
  if [[ $up -ne 1 ]]; then echo "PHASE1_FAIL" >"$WORK/result.txt"; echo "--- A ---"; cat "$WORK/a.log"; echo "--- B ---"; cat "$WORK/b.log"; kill $BPID 2>/dev/null || true; exit 0; fi

  # Phase 2 — silently blackhole the path: down B is interface.
  # The clock starts before the blackhole, on the monotonic clock (smoke_now_ms):
  # whatever is observed from here on happened at or after it, and the delay
  # cannot come out negative the way a stepped wall clock once made it (#75).
  t0=$(smoke_now_ms)
  nsenter -t $BPID -n ip link set veth1 down

  # Wait for A is OSPFv3 neighbour to leave Full (the adjacency is removed).
  # Polled against a deadline on that clock, not an iteration count, which a
  # slow `show` under load would stretch.
  left=0 down_ms=-1 deadline=$(( t0 + 10000 ))
  while (( $(smoke_now_ms) < deadline )); do
    if ! nbr_a | grep -q "10.0.0.2.*state Full"; then
      left=1; down_ms=$(( $(smoke_now_ms) - t0 )); break
    fi
    sleep 0.1
  done

  echo "=== A: show ospf3 neighbors (after blackhole) ==="; nbr_a
  echo "=== A: show bfd (after blackhole) ==="; bfd_a
  printf "left=%s down_ms=%s\n" "$left" "$down_ms" >"$WORK/result.txt"

  kill $BPID 2>/dev/null || true
'

echo "=== result ==="
cat "$WORK/result.txt" 2>/dev/null || { echo "FAIL: no result produced"; exit 1; }

if grep -q "PHASE1_FAIL" "$WORK/result.txt"; then
  echo "FAIL: OSPFv3 adjacency / BFD did not converge"; exit 1
fi

# shellcheck disable=SC1090
eval "$(cat "$WORK/result.txt")"  # sets left, down_ms
ok=1
if [[ "${left:-0}" -ne 1 ]]; then
  echo "FAIL: OSPFv3 neighbour never left Full within 10 s of the blackhole"; ok=0
elif [[ "$down_ms" -gt 5000 ]]; then
  echo "FAIL: took ${down_ms}ms to drop the adjacency (expected well under a second)"; ok=0
else
  echo "OK: BFD dropped the OSPFv3 adjacency in ${down_ms}ms (dead interval is 40000ms)"
fi

[[ $ok -eq 1 ]] && echo "OSPFv3 BFD smoke test: OK"
exit $(( ok == 1 ? 0 : 1 ))
