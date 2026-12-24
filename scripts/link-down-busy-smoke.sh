#!/usr/bin/env bash
# Link down smoke test for a busy router — a link failure is noticed at once while the
# router writes a large table into the kernel. Self-contained, rootless: runs inside a
# throwaway namespace (`smoke_ns`) and never touches the host.
#
# up0 carries many static routes, lan0 runs RIP. up0 goes down and comes back: the router
# installs all routes again. While it does so, lan0 loses its carrier.
#
# Checks:
#   * RIP gives lan0 up within a second, with the router still at work;
#   * all static routes are there in the end.
#
# Usage:  bash scripts/link-down-busy-smoke.sh [ROUTES]        (default: 60000)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

ROUTES=${1:-60000}
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

{
  printf 'router-id = "10.0.0.1"\n[rip]\nenabled = true\ninterfaces = ["lan0"]\n'
  awk -v n="$ROUTES" 'BEGIN { for (i = 0; i < n; i++)
    printf "[[static]]\nprefix = \"100.%d.%d.%d/32\"\nvia = \"10.0.1.2\"\n", 64 + i / 65536, i / 256 % 256, i % 256 }'
} >"$WORK/a.toml"

cat >"$WORK/inner.sh" <<'INNER'
set -euo pipefail
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
installed() { ip route show via 10.0.1.2 | wc -l; }
await() { # await SECONDS COMMAND...
  local limit=$1 t0; shift
  t0=$(smoke_now_ms)
  until "$@"; do
    (($(smoke_now_ms) - t0 < limit * 1000)) || return 1
    sleep 0.02
  done
}
all() { (($(installed) == ROUTES)); }
some() { (($(installed) > 0)); }
none() { (($(installed) == 0)); }
given_up() { grep -q "RIP lets go of the interface interface=lan0" "$WORK/a.log"; }

ip link set lo up
for i in up0:10.0.1.1 lan0:10.0.2.1; do
  ip link add "${i%%:*}" type veth peer name "${i%%:*}p"
  ip link set "${i%%:*}p" up
  ip link set "${i%%:*}" up
  ip addr add "${i#*:}/24" dev "${i%%:*}"
done
NO_COLOR=1 RUST_LOG=${RUST_LOG:-info,wren::router=debug} "$WREN" -c "$WORK/a.toml" --backend kernel \
  --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
await 90 all || fail "only $(installed) of $ROUTES routes installed at the start"
sleep 2

ip link set up0 down
await 10 none || fail "the kernel still has $(installed) routes"
sleep 1
t0=$(smoke_now_ms)
ip link set up0 up
await 10 some || fail "the routes do not return"
sleep 0.3
ip link set lan0p down
t1=$(smoke_now_ms)
if await 30 given_up; then
  ms=$(($(smoke_now_ms) - t1)) count=$(installed)
  ((count < ROUTES)) || fail "the router was done already: use more routes"
  if ((ms < 1000)); then pass "RIP gave lan0 up after $ms ms, with $count routes installed"
  else fail "RIP gave lan0 up after $ms ms only"; fi
else
  fail "RIP keeps lan0"
fi
if await 90 all; then pass "all routes are back after $(($(smoke_now_ms) - t0)) ms"
else fail "only $(installed) of $ROUTES routes are back"; fi
if ((bad)); then grep -v "best route" "$WORK/a.log" | tail -n 30 | cut -c1-300; fi
exit "$bad"
INNER

export WREN WORK ROUTES
smoke_ns --timeout 280 bash "$WORK/inner.sh" || { echo "link down while busy smoke test: FAIL"; exit 1; }
echo "link down while busy smoke test: OK"
