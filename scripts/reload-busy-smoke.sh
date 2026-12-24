#!/usr/bin/env bash
# Reload smoke test — `wren reload` while wren compares its routes with the kernel.
# Self-contained, rootless: runs inside a throwaway namespace (`smoke_ns`) and never
# touches the host.
#
# One daemon with ROUTES static routes, so that a comparison takes a while. Somebody removes
# one of them from the kernel, which starts a comparison at once.
#
# Checks:
#   * reloads that arrive before, during and after a comparison all succeed, and the route
#     that the file has now is in the kernel;
#   * a client that is killed while it waits does not hold up the next one;
#   * when wren is stopped, it ends in time, and so does every client that waits.
#
# Usage:  bash scripts/reload-busy-smoke.sh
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
export WREN WORK

smoke_ns --timeout 120 bash -euo pipefail <<'TEST'
ROUTES=20000
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
wren() { "$WREN" --socket "$WORK/a.sock" "$@"; }
blackhole() { printf '[[static]]\nprefix = "%s"\nblackhole = true\n' "$1"; }
compare() { ip route del blackhole 10.0.0.7/32 proto static; }
has_route() { ip route show type blackhole "$1" | grep -q .; }
wait_for() { # wait_for SECONDS COMMAND...
  local end=$(($(smoke_now_ms) + $1 * 1000))
  shift
  until "$@"; do
    (($(smoke_now_ms) < end)) || return 1
    sleep 0.02
  done
}
is_converged() { wren show reload 2>/dev/null | grep -qx "state converged"; }

ip link set lo up
{
  echo 'router-id = "10.0.0.1"'
  for ((i = 0; i < ROUTES; i++)); do blackhole "10.0.$((i / 256)).$((i % 256))/32"; done
} >"$WORK/base.toml"
cp "$WORK/base.toml" "$WORK/a.toml"
"$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
daemon=$!
wait_for 30 is_converged || { cat "$WORK/a.log"; echo "FAIL: wren does not start"; exit 1; }

echo "=== reloads around a comparison ==="
for round in 1 2 3; do
  { cat "$WORK/base.toml"; blackhole "192.0.2.$round/32"; } >"$WORK/a.toml"
  compare
  clients=()
  for i in $(seq 1 10); do
    wren reload >"$WORK/reload.$i" 2>&1 & clients+=($!)
    sleep 0.03
  done
  refused=0
  for i in $(seq 1 10); do
    wait "${clients[i - 1]}" || { refused=$((refused + 1)); grep '^detail' "$WORK/reload.$i" || true; }
  done
  if ((refused)); then fail "round $round: $refused of 10 reloads were refused"
  else pass "round $round: 10 reloads succeeded"; fi
  if has_route "192.0.2.$round/32"; then pass "the new route is in the kernel"
  else fail "the new route is missing"; fi
  wait_for 5 has_route 10.0.0.7/32 || fail "the removed route is not back"
done

echo "=== a client goes away while it waits ==="
compare
clients=()
for _ in $(seq 1 10); do wren reload >/dev/null 2>&1 & clients+=($!); sleep 0.03; done
kill -KILL "${clients[@]}" 2>/dev/null || true
if wren reload >"$WORK/reload" 2>&1; then pass "the next reload succeeds"
else fail "the next reload fails"; cat "$WORK/reload"; fi

echo "=== wren stops while clients wait ==="
compare
clients=()
for _ in $(seq 1 5); do wren reload >/dev/null 2>&1 & clients+=($!); sleep 0.03; done
t0=$(smoke_now_ms)
kill -TERM "$daemon"
wait "$daemon" || fail "wren ends with an error"
took=$(($(smoke_now_ms) - t0))
((took < 4000)) && pass "wren ends after $took ms" || fail "wren ends after $took ms"
for client in "${clients[@]}"; do wait "$client" || true; done
took=$(($(smoke_now_ms) - t0))
((took < 4500)) && pass "no client is left after $took ms" || fail "a client waited $took ms"

((bad == 0)) || { grep -v "best route" "$WORK/a.log" | tail -20; exit 1; }
echo "reload while busy smoke test: OK"
TEST
