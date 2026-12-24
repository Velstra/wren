#!/usr/bin/env bash
# Stopped protocol smoke test — the routes of a protocol leave with it, and one that
# failed is shown and started again. Self-contained, rootless: runs inside throwaway
# namespaces (`smoke_ns`) and never touches the host.
#
#   B --- RIP, RIPng --- A --- OSPF, IS-IS, BGP --- C
#
# B announces one route per address family. A passes the one from RIP on into OSPF, and its
# connected networks into BGP. C announces one route in IS-IS and one in BGP.
#
# Checks:
#   * a reload that changes a setting of RIP does not interrupt its route;
#   * a reload that removes RIP withdraws its route from A's kernel and `show routes`, and
#     from C, within LIMIT seconds; the route of RIPng stays;
#   * C loses the network between A and B then, too: no protocol of A is on it any more;
#   * with RIP configured again both routers have the route again;
#   * VRRP cannot start, because it may not write its state: `show reload` is `degraded`
#     and names it with the error, the log says what to do, and a reload succeeds;
#   * a reload of the same file starts VRRP once it can, and the state is `converged`;
#   * the answer of each of these reloads has the state after it, not the one before;
#   * when the daemon stops, the routes of RIP, RIPng, IS-IS and BGP stay in the kernel
#     without an interruption.
#
# Usage:  bash scripts/stopped-protocol-smoke.sh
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
export WREN WORK

smoke_ns --timeout 150 bash -euo pipefail <<'TEST'
LIMIT=3
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
a() { "$WREN" --socket "$WORK/a.sock" "$@"; }
in_b() { nsenter -t "$BPID" -n "$@"; }
in_c() { nsenter -t "$CPID" -n "$@"; }
within() { # within SECONDS WHAT COMMAND...
  local limit=$1 what=$2 t0 took
  shift 2
  t0=$(smoke_now_ms)
  until "$@" >/dev/null 2>&1; do
    took=$(($(smoke_now_ms) - t0))
    if ((took > limit * 1000)); then fail "$what: not within $limit s"; return; fi
    sleep 0.05
  done
  pass "$what after $(($(smoke_now_ms) - t0)) ms"
}
not() { ! "$@"; }
a_has() { ip route show 10.91.0.0/16 | grep -q "via 10.0.1.2 dev b0"; }
a_shows() { a show routes rip | grep -q "^10.91.0.0/16 "; }
a_has_v6() { ip -6 route show 2001:db8:91::/48 | grep -q "via fe80::2 dev b0"; }
a_has_isis() { ip route show 10.93.0.0/16 proto isis | grep -q "via 10.0.2.2 dev c0"; }
a_has_bgp() { ip route show 10.92.0.0/16 proto bgp | grep -q "via 10.0.2.2 dev c0"; }
c_has() { in_c ip route show 10.91.0.0/16 | grep -q "via 10.0.2.1 dev c1"; }
c_has_net() { in_c ip route show 10.0.1.0/24 proto bgp | grep -q "via 10.0.2.1 dev c1"; }
state() { a show reload | grep -qx "state $1"; }
reload_says() { # reload_says STATE: the receipt has to say so itself
  local receipt
  receipt=$(a reload) || fail "the reload failed"
  if grep -qx "state $1" <<<"$receipt"; then pass "the reload says $1"; else fail "the reload does not say $1: $receipt"; fi
}

config() { # config RIP-METRIC|off [ha]
  echo 'router-id = "10.0.0.1"'
  if [[ $1 != off ]]; then
    printf '[rip]\nenabled = true\ninterfaces = ["b0"]\nredistribute-metric = %s\n' "$1"
  fi
  printf '[ripng]\nenabled = true\ninterfaces = ["b0"]\n'
  printf '[ospf]\nenabled = true\nhello-interval = 1\ndead-interval = 4\n'
  printf 'network-type = "point-to-point"\ninterfaces = ["c0"]\nredistribute = ["rip"]\n'
  printf '[isis]\nenabled = true\ninterfaces = ["c0"]\n'
  printf '[bgp]\nenabled = true\nlocal-as = 65001\nebgp-require-policy = false\n'
  printf 'redistribute = ["connected"]\n'
  printf '[[bgp.neighbor]]\naddress = "10.0.2.2"\nremote-as = 65003\n'
  if [[ ${2:-} == ha ]]; then
    printf '[ha]\ncluster = "stopped-protocol-smoke"\nnode = 1\npriority = 100\n'
    printf 'secret = "only-for-this-test-only-for-this-test"\nwitness = "10.0.1.2:7000"\n'
    printf '[[vrrp]]\ninterface = "b0"\nvrid = 7\nvirtual-address = ["10.0.1.100"]\nprefix-length = 24\n'
  fi
}

# The state of VRRP with [ha] goes there. Not writable for now, whoever runs this.
mount -t tmpfs -o ro none /run
ip link set lo up
unshare -n -- sleep 300 & BPID=$!
unshare -n -- sleep 300 & CPID=$!
smoke_wait_netns "$BPID" "$CPID"
in_b ip link set lo up
in_c ip link set lo up
ip link add b0 type veth peer name b1 netns "$BPID"
ip link add c0 type veth peer name c1 netns "$CPID"
ip link set b0 addrgenmode none; in_b ip link set b1 addrgenmode none
ip addr add 10.0.1.1/24 dev b0; ip addr add fe80::1/64 dev b0 nodad; ip link set b0 up
in_b ip addr add 10.0.1.2/24 dev b1; in_b ip addr add fe80::2/64 dev b1 nodad; in_b ip link set b1 up
ip addr add 10.0.2.1/24 dev c0; ip link set c0 up
in_c ip addr add 10.0.2.2/24 dev c1; in_c ip link set c1 up

cat >"$WORK/b.toml" <<'EOF'
router-id = "10.0.0.2"
[[static]]
prefix = "10.91.0.0/16"
blackhole = true
[[static]]
prefix = "2001:db8:91::/48"
blackhole = true
[rip]
enabled = true
interfaces = ["b1"]
redistribute = ["static"]
[ripng]
enabled = true
interfaces = ["b1"]
redistribute = ["static"]
EOF
cat >"$WORK/c.toml" <<'EOF'
router-id = "10.0.0.3"
[ospf]
enabled = true
hello-interval = 1
dead-interval = 4
network-type = "point-to-point"
interfaces = ["c1"]
[isis]
enabled = true
interfaces = ["c1"]
redistribute = ["static"]
[bgp]
enabled = true
local-as = 65003
ebgp-require-policy = false
network = ["10.92.0.0/16"]
[[bgp.neighbor]]
address = "10.0.2.1"
remote-as = 65001
[[static]]
prefix = "10.93.0.0/16"
blackhole = true
EOF
export NO_COLOR=1 RUST_LOG=info
in_b "$WREN" -c "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
in_c "$WREN" -c "$WORK/c.toml" --backend kernel --socket "$WORK/c.sock" >"$WORK/c.log" 2>&1 &
config 1 >"$WORK/a.toml"
"$WREN" -c "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
daemon=$!
within 40 "A has the route from RIP" a_has
within 40 "A has the route from RIPng" a_has_v6
within 40 "C has the route through OSPF" c_has
within 40 "A has the route from IS-IS" a_has_isis
within 40 "A has the route from BGP" a_has_bgp
within 40 "C has the network between A and B" c_has_net

echo "=== a setting of RIP changes ==="
ip -o monitor route >"$WORK/monitor" & monitor=$!
in_c ip -o monitor route >"$WORK/monitor.c" & monitor_c=$!
config 2 >"$WORK/a.toml"
a reload >/dev/null || fail "the reload failed"
sleep 6
kill "$monitor" "$monitor_c"
grep -q "protocol=\"rip\"" "$WORK/a.log" || fail "RIP was not restarted"
if grep "^Deleted 10.91" "$WORK/monitor" || grep "^Deleted 10.0.1" "$WORK/monitor.c"; then fail "the route was interrupted"; else pass "the route stayed"; fi
a_has || fail "A lost the route"
c_has || fail "C lost the route"

echo "=== RIP is removed ==="
config off >"$WORK/a.toml"
a reload >/dev/null || fail "the reload failed"
within "$LIMIT" "the route is gone from A's kernel" not a_has
within "$LIMIT" "the route is gone from C" not c_has
within "$LIMIT" "the network between A and B is gone from C" not c_has_net
if a_shows; then fail "A still shows the route"; fi
if a_has_v6; then pass "the route of RIPng stays"; else fail "the route of RIPng is gone"; fi

echo "=== RIP is back, VRRP fails ==="
config 1 ha >"$WORK/a.toml"
reload_says degraded
within 40 "A has the route again" a_has
within 40 "C has the route again" c_has
within 40 "C has the network between A and B again" c_has_net
within "$LIMIT" "the state is degraded" state degraded
a show reload | grep -E "^detail vrrp stopped: Read-only file system .*; reload or restart wren$" ||
  { fail "the failure is not named"; a show reload; }
grep -q 'ERROR.*engine stopped.*protocol="vrrp".*remedy="reload or restart wren"' "$WORK/a.log" ||
  { fail "the log does not name it"; grep -i vrrp "$WORK/a.log" || true; }
reload_says degraded
sleep 1
state degraded || fail "the failure is forgotten"

echo "=== VRRP is removed, and back ==="
config 1 >"$WORK/a.toml"
reload_says converged
config 1 ha >"$WORK/a.toml"
reload_says degraded

echo "=== VRRP can start ==="
mount -t tmpfs none /run
reload_says converged
sleep 1
state converged || { fail "VRRP failed again"; a show reload; }
a show vrrp | grep "10.0.1.100" || { fail "VRRP does not run"; a show vrrp; }
a_has || fail "A lost the route"

echo "=== the daemon stops ==="
ip -o monitor route >"$WORK/monitor" & monitor=$!
kill "$daemon"
wait "$daemon" || true
sleep 1
kill "$monitor"
if a_has && a_has_v6 && a_has_isis && a_has_bgp; then
  pass "the routes stay in the kernel"
else
  fail "routes are gone"; ip route; ip -6 route
fi
if grep -E "^Deleted (10\.9|2001:db8:91)" "$WORK/monitor"; then fail "a route was interrupted"; fi
if ((bad)); then tail -n 60 "$WORK/a.log"; fi
exit "$bad"
TEST
echo "stopped protocol smoke test: OK"
