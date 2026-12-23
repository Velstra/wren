#!/usr/bin/env bash
# Late interface smoke test for multicast — the IGMP and MLD querier, the RFC 4605 proxy
# and PIM-SM start on interfaces that appear after the daemon, and start again on one that
# is deleted and created again. Self-contained, rootless: runs inside throwaway namespaces
# (`smoke_ns`) and never touches the host.
#
# Router A has a downstream LAN late0 and a proxy upstream up0; neither exists when it
# starts. Host B joins an IPv4 and an IPv6 group on the other end of late0 and runs PIM.
#
# Checks, each within LIMIT seconds:
#   * once late0 exists, A is the querier there with its address, hears both groups and
#     finds its PIM neighbour;
#   * once up0 exists and is up, A joins both groups there;
#   * after late0 was deleted, A leaves the groups upstream and forgets the neighbour, and
#     after it was created again, everything is back.
#
# Usage:  bash scripts/late-multicast-smoke.sh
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

cat >"$WORK/a.toml" <<EOT
router-id = "10.0.0.1"
[multicast]
enabled = true
mld = true
[[multicast.interface]]
name = "late0"
role = "downstream"
[[multicast.interface]]
name = "up0"
role = "upstream"
[multicast.pim]
enabled = true
rp-address = "10.0.0.1"
interface = ["late0"]
EOT
cat >"$WORK/b.toml" <<EOT
router-id = "10.0.0.2"
[multicast]
enabled = true
igmp = false
[[multicast.interface]]
name = "late1"
[multicast.pim]
enabled = true
rp-address = "10.0.0.1"
interface = ["late1"]
EOT

cat >"$WORK/inner.sh" <<'INNER'
set -euo pipefail
LIMIT=15
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
a() { "$WREN" --socket "$WORK/a.sock" "$@"; }
in_b() { nsenter -t "$BPID" -n "$@"; }
logged() { tail -n "+$((MARK + 1))" "$WORK/a.log" | grep -Eq "$1"; }
mark() { MARK=$(wc -l <"$WORK/a.log"); }
await() { # await WHAT COMMAND...
  local what=$1 t0
  shift
  t0=$(smoke_now_ms)
  while (($(smoke_now_ms) - t0 < LIMIT * 1000)); do
    if "$@" >/dev/null 2>&1; then pass "$what after $(($(smoke_now_ms) - t0)) ms"; return; fi
    sleep 0.1
  done
  fail "$what: not within $LIMIT s"
}
has_neighbor() { a show pim neighbors | grep -q "late0 .*10.0.0.2"; }
no_neighbor() { a show pim neighbors | grep -q "no PIM neighbors"; }
create_lan() {
  ip link add late0 type veth peer name late1
  ip link set late1 netns "$BPID"
  sleep 1.5 # opened while it is still down and without an address
  ip link set late0 up; in_b ip link set late1 up
  ip addr add 10.0.0.1/24 dev late0; in_b ip addr add 10.0.0.2/24 dev late1
  in_b "$WREN" mcast-join 239.1.1.1 --iface late1 >/dev/null 2>&1 &
  in_b "$WREN" mcast-join ff15::1:1 --iface late1 >/dev/null 2>&1 &
}
lan_works() {
  await "$1: querier address" logged "IGMP querier has an address now.*addr=10.0.0.1"
  await "$1: IPv4 group" logged "IGMP membership joined.*group=239.1.1.1"
  await "$1: IPv6 group" logged "MLD membership joined.*group=ff15::1:1"
  await "$1: PIM neighbour" has_neighbor
}

ip link set lo up
unshare -n -- sleep 300 & BPID=$!
sleep 0.3
in_b ip link set lo up
export NO_COLOR=1 RUST_LOG=info
in_b "$WREN" -c "$WORK/b.toml" --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
"$WREN" -c "$WORK/a.toml" --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
daemon=$!
sleep 2.5
kill -0 "$daemon" 2>/dev/null || { fail "the daemon exited at startup"; cat "$WORK/a.log"; exit 1; }

echo "=== the LAN appears ==="
mark
create_lan
lan_works "late LAN"

echo "=== the upstream appears ==="
mark
ip link add up0 type veth peer name up0p
sleep 1.5
if logged "joining group upstream"; then fail "joined on an interface that is down"; fi
ip link set up0p up; ip link set up0 up; ip addr add 192.0.2.1/24 dev up0
await "IPv4 group joined upstream" logged "IGMP proxy: joining group upstream.*239.1.1.1"
await "IPv6 group joined upstream" logged "MLD proxy: joining group upstream.*ff15::1:1"

echo "=== the LAN is deleted and created again ==="
mark
ip link del late0
await "IPv4 group left upstream" logged "IGMP proxy: leaving group upstream.*239.1.1.1"
await "IPv6 group left upstream" logged "MLD proxy: leaving group upstream.*ff15::1:1"
await "PIM neighbour gone" no_neighbor
mark
create_lan
lan_works "LAN created again"
await "IPv4 group joined upstream again" logged "IGMP proxy: joining group upstream.*239.1.1.1"
if grep -E "ERROR|PIM: MRT_ADD_VIF failed" "$WORK/a.log"; then fail "errors in the log"; fi
if ((bad)); then echo "--- A"; tail -n 60 "$WORK/a.log"; echo "--- B"; tail -n 20 "$WORK/b.log"; fi
exit "$bad"
INNER

export WREN WORK
smoke_ns --timeout 180 bash "$WORK/inner.sh"
echo "late multicast smoke test: OK"
