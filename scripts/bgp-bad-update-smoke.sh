#!/usr/bin/env bash
# BGP error handling (RFC 7606) — a peer announces routes and then replaces them with
# UPDATEs wren may not use. Fully self-contained and rootless.
#
# An UPDATE replaces what the peer announced for the same routes, so an UPDATE that
# cannot be used has to take them away. It ends the session only if it cannot be told
# which routes those are. The peer is a
# script, scripts/bgp-bad-update/peer.py, as no BGP implementation sends such messages.
# It checks, for IPv4 with an IPv6 next hop, IPv6, EVPN and VPN-IPv4 routes:
#   * a malformed attribute beside the routes and missing mandatory attributes withdraw
#     the routes;
#   * a next hop of a wrong length, a route that is cut off and a repeated MP_REACH_NLRI
#     end the session with a NOTIFICATION;
#   * the log shows such messages, the ones that only withdraw at most once a minute;
#   * a withdrawal beside a malformed attribute counts;
#   * an EVPN withdrawal need not repeat the label and the ESI (RFC 7432 §7.2);
#   * after a graceful restart (RFC 4724), what is left of a malformed UPDATE does not
#     pass for an End-of-RIB, and IPv4 routes with an IPv6 next hop that are announced
#     again stay.
#
# wren runs with the in-memory backend: this is about BGP, not about the kernel.
#
# Usage:  bash scripts/bgp-bad-update-smoke.sh
#   WREN=path   the binary to test (default: the debug build)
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

cat >"$WORK/wren.toml" <<EOT
router-id = "192.0.2.1"
[bgp]
enabled             = true
local-as            = 65001
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "192.0.2.2"
remote-as = 65002
passive   = true
evpn      = true
vpnv4     = true
EOT

export REPO WREN WORK
smoke_ns --timeout 120 bash -c '
  set -e
  ip link set lo up
  ip addr add 192.0.2.1/32 dev lo
  ip addr add 192.0.2.2/32 dev lo
  "$WREN" --config "$WORK/wren.toml" --backend memory --socket "$WORK/sock" >"$WORK/log" 2>&1 &
  sleep 1
  if ! python3 "$REPO/scripts/bgp-bad-update/peer.py" 192.0.2.1 192.0.2.2 "$WREN" "$WORK/sock"; then
    echo "--- wren log ---"; tail -40 "$WORK/log"
    exit 1
  fi
  grep -q "routes in an UPDATE cannot be read.*ffffffff" "$WORK/log" || {
    echo "FAIL: the log does not show the UPDATE that ended a session"
    tail -5 "$WORK/log"
    exit 1
  }
  # The first session alone brings a dozen of them within seconds.
  grep "malformed BGP UPDATE" "$WORK/log" | grep -q "10.8.0.0/16.*ffffffff" || {
    echo "FAIL: the log does not name the routes of a malformed UPDATE and show it"
    exit 1
  }
  lines=$(grep -c "malformed BGP UPDATE" "$WORK/log")
  if (( lines > 3 )); then
    echo "FAIL: $lines lines about malformed UPDATEs, more than one per session and minute"
    exit 1
  fi
'
echo "bgp bad update smoke test: OK"
