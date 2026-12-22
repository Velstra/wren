#!/usr/bin/env bash
# Late VRRP interface smoke test — a virtual router whose interface is missing when the
# daemon starts does not keep the others from running, and starts once the interface
# appears. Rootless: runs in throwaway namespaces (`smoke_ns`), never touches the host.
#
# Checks:
#   * `wren check` accepts the file and warns about the missing interface;
#   * while wan0 is missing, the router on lan0 is master and holds its address, the one
#     on wan0 is listed as initialize, and there is one warning, not one per attempt;
#   * wan0 appears, first without an address: no election; with one: master;
#   * wan0 is deleted: only its router stops; created again: master again;
#   * at shutdown both addresses are released.
#
# Usage:  bash scripts/late-vrrp-smoke.sh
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

# The missing one first: the order must not matter.
cat >"$WORK/a.toml" <<'TOML'
router-id = "192.0.2.1"
[[vrrp]]
interface = "wan0"
vrid = 52
priority = 200
advert-interval = 20
virtual-address = ["198.51.100.254"]
prefix-length = 24
[[vrrp]]
interface = "lan0"
vrid = 51
priority = 200
advert-interval = 20
virtual-address = ["192.0.2.254"]
prefix-length = 24
TOML

cat >"$WORK/inner.sh" <<'INNER'
set -euo pipefail
export NO_COLOR=1 RUST_LOG=${RUST_LOG:-info}
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
is() { "$WREN" --socket "$WORK/a.sock" show vrrp | grep -Eq "^$1 .* $2 "; }
holds() { ip -4 addr show dev "$1" 2>/dev/null | grep -q "$2"; }
await() { # await WHAT COMMAND...
  local what=$1 t0; shift
  t0=$(smoke_now_ms)
  while (($(smoke_now_ms) - t0 < 10000)); do
    if "$@" 2>/dev/null; then pass "$what after $(($(smoke_now_ms) - t0)) ms"; return; fi
    sleep 0.05
  done
  fail "$what: not within 10 s"
}
create_wan() { ip link add wan0 type veth peer name wan1; ip link set wan0 up; ip link set wan1 up; }

ip link set lo up
ip link add lan0 type veth peer name lan1
ip link set lan0 up; ip link set lan1 up
ip addr add 192.0.2.1/24 dev lan0

if "$WREN" -c "$WORK/a.toml" check >/dev/null 2>"$WORK/check.err"; then pass "check accepts the file"
else fail "check refuses the file"; fi
n=$(grep -c '^warning: \[\[vrrp\]\] interface "wan0" does not exist' "$WORK/check.err" || true)
if ((n == 1)) && ! grep -q lan0 "$WORK/check.err"; then pass "check warns for wan0"
else fail "check does not warn as expected"; cat "$WORK/check.err"; fi

"$WREN" -c "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
daemon=$!
await "master on lan0 without wan0" is 51 master
await "wan0 is listed as initialize" is 52 initialize
await "lan0 holds its address" holds lan0 192.0.2.254
sleep 1
n=$(grep -c "WARN.*wan0" "$WORK/a.log" || true)
if ((n == 1)); then pass "one warning"; else fail "$n warnings"; fi

create_wan
sleep 1
if is 52 initialize && ! holds wan0 198.51.100.254; then pass "no election without an address"
else fail "an election without an address"; fi
ip addr add 198.51.100.1/24 dev wan0
await "master on wan0" is 52 master
await "wan0 holds its address" holds wan0 198.51.100.254

ip link del wan0
await "the router on wan0 stops with it" is 52 initialize
if is 51 master && holds lan0 192.0.2.254; then pass "lan0 is unaffected"; else fail "lan0 is affected"; fi
create_wan
ip addr add 198.51.100.1/24 dev wan0
await "master on the wan0 created again" is 52 master
await "it holds its address" holds wan0 198.51.100.254

kill -INT "$daemon"
wait "$daemon" || true
if holds lan0 192.0.2.254 || holds wan0 198.51.100.254; then fail "an address is left"
else pass "both addresses are released"; fi
if grep "VRRP engine stopped" "$WORK/a.log"; then fail "the engine gave up"; fi
if ((bad)); then tail -n 60 "$WORK/a.log"; fi
exit "$bad"
INNER

export WREN WORK
smoke_ns --timeout 90 bash "$WORK/inner.sh" || { echo "late VRRP interface smoke test: FAIL"; exit 1; }
echo "late VRRP interface smoke test: OK"
