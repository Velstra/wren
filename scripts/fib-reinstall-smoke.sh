#!/usr/bin/env bash
# FIB reinstall smoke test — a route the kernel dropped comes back promptly once the
# kernel can take it again, not at the next periodic pass 15 s later. Self-contained,
# rootless: runs inside throwaway namespaces (`smoke_ns`) and never touches the host.
#
# Topology, one daemon with static default routes via a gateway, IPv4 and IPv6:
#   * wan0 (192.0.2.2/24, 2001:db8:1::2/64) in the main table;
#   * vrf0 (198.51.100.2/24, 2001:db8:2::2/64) in VRF blue, table 100;
#   * gone0 (203.0.113.2/24), deleted during the test: its route can never be
#     installed again.
#
# Checks, each with a limit of 1 s:
#   * link down, link up, address back: all four default routes return;
#   * an IPv6 address that goes through duplicate address detection: the route is
#     there at the latest that long after the address became usable;
#   * someone deletes or replaces a route by hand: it is put back;
#   * one link has lost its carrier (the far end is down): routes of the other links,
#     and routes deleted by hand, still return;
#   * a flapping link and a route that can never be installed cost a bounded number
#     of passes and log lines, no passes at all once the link is quiet, and the
#     routes still return in time afterwards.
#
# Usage:  bash scripts/fib-reinstall-smoke.sh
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
router-id = "192.0.2.2"

[[vrf]]
name       = "blue"
table      = 100
interfaces = ["vrf0"]

[[static]]
prefix = "0.0.0.0/0"
via    = "192.0.2.1"
[[static]]
prefix = "::/0"
via    = "2001:db8:1::1"
[[static]]
prefix = "0.0.0.0/0"
via    = "198.51.100.1"
vrf    = "blue"
[[static]]
prefix = "::/0"
via    = "2001:db8:2::1"
vrf    = "blue"
[[static]]
prefix = "10.66.0.0/16"
via    = "203.0.113.1"
EOF

cat >"$WORK/inner.sh" <<'EOF'
set -euo pipefail
LIMIT_MS=1000
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }

have() { # have FAMILY TABLE — is wren's default route there?
  ip "$1" route show table "$2" default 2>/dev/null | grep -q "via .* proto static"
}
# back WHAT SINCE_MS FAMILY TABLE — wait for the route, judge the delay.
back() {
  local what="$1" since="$2" fam="$3" table="$4" took
  for _ in $(seq 1 1800); do
    if have "$fam" "$table"; then
      took=$(($(smoke_now_ms) - since))
      if ((took <= LIMIT_MS)); then pass "$what back after $took ms"
      else fail "$what back only after $took ms (limit $LIMIT_MS)"; fi
      return
    fi
    sleep 0.01
  done
  fail "$what never came back"
}
gone() { # gone WHAT FAMILY TABLE — the kernel (not wren) must have dropped it
  for _ in $(seq 1 100); do
    have "$2" "$3" || return 0
    sleep 0.01
  done
  fail "$1 is still there; the check below proves nothing"
}
all_back() { # all_back WHAT SINCE_MS
  back "$1: IPv4 default" "$2" -4 main
  back "$1: IPv6 default" "$2" -6 main
  back "$1: IPv4 default in VRF" "$2" -4 100
  back "$1: IPv6 default in VRF" "$2" -6 100
}
links_down() { ip link set wan0 down; ip link set vrf0 down; }
# An admin-down interface keeps its IPv4 address and loses the IPv6 ones.
links_up() {
  ip link set wan0 up; ip link set vrf0 up
  ip addr add 2001:db8:1::2/64 dev wan0 "$@"
  ip addr add 2001:db8:2::2/64 dev vrf0 "$@"
}
# Ten passes may follow each other, then there is one per second. Let that allowance
# recover, so that a case is not judged by what the ones before it used up.
rest() { sleep 8; }
passes() { grep -c "forwarding-plane pass" "$WORK/a.log" || true; }

ip link set lo up
ip link add blue type vrf table 100
ip link set blue up
ip link add wan0 type veth peer name wan0p
ip link add vrf0 type veth peer name vrf0p
ip link add gone0 type veth peer name gone0p
ip link set vrf0 master blue
for i in wan0p vrf0p gone0p gone0; do ip link set "$i" up; done
ip addr add 192.0.2.2/24 dev wan0
ip addr add 198.51.100.2/24 dev vrf0
ip addr add 203.0.113.2/24 dev gone0
links_up nodad

NO_COLOR=1 RUST_LOG=info,wren::router=debug \
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
for _ in $(seq 1 100); do have -6 100 && have -4 main && break; sleep 0.1; done
for t in main 100; do
  for f in -4 -6; do have "$f" "$t" || fail "no default route ($f, table $t) at start"; done
done
sleep 0.5

echo "=== link down for 2 s and back ==="
links_down
gone "the IPv4 default" -4 main; gone "the IPv6 default" -6 main
gone "the IPv4 VRF default" -4 100; gone "the IPv6 VRF default" -6 100
sleep 2
t0=$(smoke_now_ms); links_up nodad
all_back "link back" "$t0"

echo "=== link back, IPv6 address through DAD ==="
links_down; gone "the IPv6 default" -6 main; sleep 0.5
links_up
ip -6 addr show dev wan0 tentative | grep -q 2001:db8:1::2 || fail "the address skipped DAD; this check proves nothing"
for _ in $(seq 1 500); do
  ip -6 addr show dev wan0 tentative | grep -q 2001:db8:1::2 || break
  sleep 0.01
done
t0=$(smoke_now_ms)
all_back "DAD done" "$t0"

echo "=== IPv4 address removed and added on a link that stays up ==="
ip addr del 192.0.2.2/24 dev wan0; gone "the IPv4 default" -4 main; sleep 0.5
t0=$(smoke_now_ms); ip addr add 192.0.2.2/24 dev wan0
back "address back: IPv4 default" "$t0" -4 main

rest
echo "=== routes deleted by hand ==="
t0=$(smoke_now_ms)
ip route del default; ip -6 route del default
ip route del default table 100; ip -6 route del default table 100
sleep 0.02
all_back "deleted by hand" "$t0"

echo "=== route replaced by hand ==="
ip route replace default via 192.0.2.77
t0=$(smoke_now_ms)
for _ in $(seq 1 1800); do ip route show default | grep -q "via 192.0.2.1 .*proto static" && break; sleep 0.01; done
took=$(($(smoke_now_ms) - t0))
if ((took <= LIMIT_MS)); then pass "replaced by hand: put back after $took ms"
else fail "replaced by hand: put back only after $took ms"; fi

rest
echo "=== carrier lost on one link, the other one flaps ==="
# The kernel keeps the routes of a link that only lost its carrier and marks them.
ip link set wan0p down
for _ in $(seq 1 200); do ip route show default | grep -q linkdown && break; sleep 0.01; done
ip route show default | grep -q linkdown || fail "no linkdown mark; this check proves nothing"
ip link set vrf0 down
gone "the IPv4 VRF default" -4 100; gone "the IPv6 VRF default" -6 100
sleep 0.5
t0=$(smoke_now_ms); ip link set vrf0 up; ip addr add 2001:db8:2::2/64 dev vrf0 nodad
back "other link back: IPv4 default in VRF" "$t0" -4 100
back "other link back: IPv6 default in VRF" "$t0" -6 100
have -4 main || fail "the route of the link without carrier was removed"
t0=$(smoke_now_ms); ip route del default table 100; ip -6 route del default table 100
sleep 0.02
back "deleted by hand meanwhile: IPv4 default in VRF" "$t0" -4 100
back "deleted by hand meanwhile: IPv6 default in VRF" "$t0" -6 100
# Even the route of that very link: Linux accepts it without carrier.
t0=$(smoke_now_ms); ip route del default; sleep 0.02
back "deleted by hand meanwhile: IPv4 default without carrier" "$t0" -4 main
ip link set wan0p up
if grep -q "inventory failed" "$WORK/a.log"; then fail "wren could not read the kernel's routes"; fi

rest
echo "=== a route that can never be installed, then a flapping link ==="
ip link del gone0
sleep 1.5
p0=$(passes); sleep 5; p1=$(passes)
# The periodic pass may fall into the window once.
if ((p1 - p0 <= 1)); then pass "an uninstallable route causes no passes while nothing changes ($((p1 - p0)) in 5 s)"
else fail "$((p1 - p0)) passes in 5 s with nothing changing"; fi

p0=$(passes); l0=$(wc -l <"$WORK/a.log"); w0=$(grep -c WARN "$WORK/a.log" || true); t0=$(smoke_now_ms)
for _ in $(seq 1 60); do links_down; sleep 0.05; links_up nodad; sleep 0.05; done
flap=$(($(smoke_now_ms) - t0))
all_back "after 60 flaps" "$(smoke_now_ms)"
sleep 1.5
p1=$(passes); w1=$(grep -c WARN "$WORK/a.log" || true); l1=$(wc -l <"$WORK/a.log")
# Ten passes at once, then one a second.
bound=$((10 + flap / 1000 + 4))
if ((p1 - p0 <= bound)); then pass "$((p1 - p0)) passes for 60 flaps in $flap ms (bound $bound)"
else fail "$((p1 - p0)) passes for 60 flaps in $flap ms (bound $bound)"; fi
if ((w1 - w0 <= 10)); then pass "$((w1 - w0)) warnings, $((l1 - l0)) log lines for 60 flaps"
else fail "$((w1 - w0)) warnings for 60 flaps"; fi
# The last flap may have left one more pass for later.
sleep 2
p0=$(passes); sleep 3; p1=$(passes)
if ((p1 - p0 <= 1)); then pass "quiet again after the flaps ($((p1 - p0)) passes in 3 s)"
else fail "$((p1 - p0)) passes in 3 s after the flaps ended"; fi
exit "$bad"
EOF

export WREN WORK
rc=0
smoke_ns --timeout 240 bash "$WORK/inner.sh" || rc=$?
if [[ $rc -ne 0 ]]; then echo '--- daemon log ---'; tail -n 200 "$WORK/a.log"; exit 1; fi
echo "FIB reinstall smoke test: OK"
