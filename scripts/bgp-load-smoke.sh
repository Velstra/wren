#!/usr/bin/env bash
# BGP load test — one wren between a peer that announces a large table, one that takes
# it, one that connects late, and one that stops reading. Fully self-contained and
# rootless.
#
# A session used to be reset when 256 changes were waiting for it, so a table of some
# thousand routes never got through. What is checked now, by scripts/bgp-load/peers.py:
#   * the receiver and the late peer end up with exactly the announced routes, changes
#     and withdrawals in the middle of the load included, and no session is reset;
#   * End-of-RIB follows the complete table;
#   * the stalled peer holds nobody up, and is given up at its hold time, not before;
#   * KEEPALIVEs keep coming during the load.
# It also prints the times and the memory, for docs/src/protocols/bgp.md.
#
# wren runs with the in-memory backend: this is about BGP, not about the kernel.
#
# Usage:  bash scripts/bgp-load-smoke.sh [ROUTES [PACK]]
#   ROUTES      how many routes (default 50000)
#   PACK        how many of them share their path attributes (default 10)
#   WREN=path   the binary to test (default: the debug build)
#   LIMIT=secs  how long all of it may take (default 300)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"
ROUTES="${1:-50000}" PACK="${2:-10}" LIMIT="${LIMIT:-300}" HOLD=9

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat >"$WORK/wren.toml" <<EOF
router-id = "192.0.2.1"
[bgp]
enabled             = true
local-as            = 65001
hold-time           = $HOLD
ebgp-require-policy = false
EOF
for i in 2 3 4 5; do
  cat >>"$WORK/wren.toml" <<EOF
[[bgp.neighbor]]
address   = "192.0.2.$i"
remote-as = 6500$i
passive   = true
EOF
done

export REPO WREN WORK ROUTES PACK LIMIT HOLD
smoke_ns bash -c '
  set -e
  ip link set lo up
  for i in 1 2 3 4 5; do ip addr add 192.0.2.$i/32 dev lo; done
  # A small send buffer, so that a peer that stops reading is felt in wren and not
  # hidden by the kernel.
  echo "4096 16384 65536" >/proc/sys/net/ipv4/tcp_wmem

  "$WREN" --config "$WORK/wren.toml" --backend memory --socket "$WORK/sock" >"$WORK/log" 2>&1 &
  WPID=$!
  sleep 1

  ok=1
  python3 "$REPO/scripts/bgp-load/peers.py" 192.0.2.1 $WPID \
    "$ROUTES" "$PACK" "$HOLD" "$LIMIT" || ok=0
  n=$(grep -c "BGP session established" "$WORK/log" || true)
  [[ $n -eq 4 ]] || { echo "FAIL: $n sessions instead of 4"; ok=0; }
  [[ $ok -eq 1 ]] || { echo "--- wren log ---"; tail -40 "$WORK/log"; }
  exit $((1 - ok))
'
echo "bgp load smoke test: OK"
