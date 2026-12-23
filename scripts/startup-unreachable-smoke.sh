#!/usr/bin/env bash
# Startup smoke test — wren starts although the kernel cannot take some of its routes
# yet, says which ones are missing, and installs them once it can. Self-contained,
# rootless: runs inside throwaway namespaces and never touches the host.
#
# One daemon with static routes, IPv4 and IPv6:
#   * lan0 (10.10.0.2/24) is ready from the start, and so is a blackhole route;
#   * wan0 is down and has no address yet, like an uplink before DHCP;
#   * tun0 does not exist yet, like a tunnel that comes up later;
#   * vrf0 in VRF blue (table 100) is up without an address.
#
# Checks:
#   * the daemon runs, answers, and has installed what the kernel can take;
#   * `show routes` and `show reload` name exactly the routes that are missing;
#   * each one is in the kernel with the next periodic pass (every 15 s) after the
#     kernel can take it, and is no longer reported as missing;
#   * a reload succeeds while routes are missing, and starts the protocol it adds;
#   * one that adds a route the kernel refuses does not, also when it is repeated;
#   * a file with an error is still refused, by `wren check` and by the daemon; so is
#     a start without the right to write routes.
#
# Usage:  bash scripts/startup-unreachable-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WREN="$REPO/target/debug/wren"

echo "building wren (debug) ..."
(cd "$REPO" && cargo build -p wren-daemon)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat >"$WORK/a.toml" <<EOF
router-id = "10.10.0.2"

[[vrf]]
name       = "blue"
table      = 100
interfaces = ["vrf0"]

[[static]]
prefix = "10.20.0.0/16"
via    = "10.10.0.1"
[[static]]
prefix    = "10.30.0.0/16"
blackhole = true
[[static]]
prefix = "0.0.0.0/0"
via    = "192.0.2.1"
[[static]]
prefix = "::/0"
via    = "2001:db8:1::1"
[[static]]
prefix = "10.40.0.0/16"
dev    = "tun0"
[[static]]
prefix = "2001:db8:40::/48"
via    = "2001:db8:4::1"
dev    = "tun0"
[[static]]
prefix = "0.0.0.0/0"
via    = "198.51.100.1"
vrf    = "blue"
EOF
# The same file with a gateway that is no address, and with a VRF that is not defined.
sed 's/192\.0\.2\.1"/192.0.2.300"/' "$WORK/a.toml" >"$WORK/bad-gateway.toml"
sed 's/vrf    = "blue"/vrf    = "red"/' "$WORK/a.toml" >"$WORK/bad-vrf.toml"

# The same file with a protocol added.
{ cat "$WORK/a.toml"; printf '\n[ospf]\nenabled = true\n[[ospf.interface]]\nname = "lan0"\narea = "0.0.0.0"\n'; } >"$WORK/ospf.toml"
# And with a new static route whose gateway nobody has.
printf '[[static]]\nprefix = "10.50.0.0/16"\nvia = "203.0.113.1"\n' | cat "$WORK/ospf.toml" - >"$WORK/mistake.toml"

cat >"$WORK/inner.sh" <<'EOF'
set -euo pipefail
# Wren retries on its periodic pass, every 15 s (FIB_RECONCILE_INTERVAL), and does not
# watch the kernel for the moment a route becomes possible. 3 s on top for a busy host.
LIMIT_MS=18000
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
now_ms() { # milliseconds since boot: the wall clock can step backwards
  local up
  read -r up _ </proc/uptime
  echo $((10#${up/./}0))
}
wren() { "$WREN" --socket "$WORK/a.sock" "$@"; }

reload() { # reload — one that comes during a reconciliation is refused; ask again
  local rc out
  for _ in $(seq 1 50); do
    rc=0
    out=$(wren reload 2>&1) || rc=$?
    [[ $out == *"reconciliation busy"* ]] || break
    sleep 0.05
  done
  printf '%s\n' "$out"
  return "$rc"
}

have() { # have FAMILY TABLE PREFIX — did wren install it?
  ip "$1" route show table "$2" exact "$3" 2>/dev/null | grep -q "proto static"
}
back() { # back WHAT SINCE_MS FAMILY TABLE PREFIX — wait for the route, judge the delay
  local took
  for _ in $(seq 1 2500); do
    if have "$3" "$4" "$5"; then
      took=$(($(now_ms) - $2))
      if ((took <= LIMIT_MS)); then pass "$1 installed after $took ms"
      else fail "$1 installed only after $took ms (limit $LIMIT_MS)"; fi
      return
    fi
    sleep 0.01
  done
  fail "$1 was never installed"
}
# missing WANT... — `show routes` marks exactly these, and `show reload` names them.
missing() {
  local want shown named
  want=$(printf '%s\n' "$@" | sort)
  # The report follows the readback of the kernel, a moment after the route itself.
  for _ in $(seq 1 100); do
    shown=$(wren show routes | awk '/ pending \(.*\)$/ {t = 254; for (i = 2; i < NF; i++) if ($i == "table") t = $(i + 1); print t, $1}' | sort)
    named=$(wren show reload | awk '$1 == "failed-route" {print $2, $3}' | sort)
    if [[ "$shown" == "$want" && "$named" == "$want" ]]; then
      pass "reported as missing: ${*:-nothing}"
      return
    fi
    sleep 0.01
  done
  fail "expected as missing: ${*:-nothing}"
  wren show routes || true; wren show reload || true
}

ip link set lo up
ip link add blue type vrf table 100; ip link set blue up
ip link add name lan0 type veth peer name lan0p
ip link add name wan0 type veth peer name wan0p
ip link add name vrf0 type veth peer name vrf0p
ip link set vrf0 master blue
for i in lan0 lan0p wan0p vrf0 vrf0p; do ip link set "$i" up; done
ip addr add 10.10.0.2/24 dev lan0

echo "=== files with an error are refused ==="
"$WREN" --config "$WORK/a.toml" check >/dev/null || fail "check refuses a valid file"
for f in bad-gateway bad-vrf; do
  if "$WREN" --config "$WORK/$f.toml" check >/dev/null 2>&1; then fail "check accepts $f.toml"
  else pass "check refuses $f.toml"; fi
  rc=0
  timeout 5 "$WREN" --config "$WORK/$f.toml" --backend kernel --socket "$WORK/bad.sock" >"$WORK/$f.log" 2>&1 || rc=$?
  if ((rc == 1)); then pass "the daemon refuses $f.toml"
  else fail "the daemon did not refuse $f.toml (exit $rc)"; fi
done
rc=0
timeout 5 setpriv --bounding-set -net_admin \
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/bad.sock" >"$WORK/noperm.log" 2>&1 || rc=$?
if ((rc == 1)) && grep -q "not permitted" "$WORK/noperm.log"; then pass "no start without the right to write routes"
else fail "a start without the right to write routes ended with $rc"; tail -n 5 "$WORK/noperm.log"; fi

echo "=== start with unreachable gateways ==="
NO_COLOR=1 RUST_LOG=info,wren::router=debug \
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
daemon=$!
for _ in $(seq 1 50); do wren show vrf >/dev/null 2>&1 && break; sleep 0.1; done
if ! kill -0 "$daemon" 2>/dev/null; then
  fail "the daemon exited at startup"
  exit 1
fi
wren show vrf >/dev/null || fail "the daemon does not answer"
have -4 main 10.20.0.0/16 || fail "the reachable route is not installed"
ip route show type blackhole | grep -q 10.30.0.0/16 || fail "the blackhole route is not installed"
missing "254 0.0.0.0/0" "254 ::/0" "254 10.40.0.0/16" "254 2001:db8:40::/48" "100 0.0.0.0/0"
wren show reload | grep -qx "state degraded" || fail "the state is not degraded"
wren show reload | grep -qx "detail applied; 5 routes pending" || fail "the number of missing routes is not reported"
n=$(grep -c "WARN.*installation pending" "$WORK/a.log" || true)
if ((n == 5)); then pass "one warning per missing route"; else fail "$n warnings for 5 missing routes"; fi

echo "=== a reload while routes are missing ==="
cp "$WORK/ospf.toml" "$WORK/a.toml"
t0=$(now_ms)
if reload >"$WORK/reload.log" 2>&1; then pass "reload succeeds after $(($(now_ms) - t0)) ms"
else fail "reload fails after $(($(now_ms) - t0)) ms"; cat "$WORK/reload.log"; fi
for _ in $(seq 1 100); do grep -q "OSPF up.*interface=lan0" "$WORK/a.log" && break; sleep 0.02; done
if grep -q "OSPF up.*interface=lan0" "$WORK/a.log"; then pass "the added protocol runs"
else fail "the added protocol does not run"; fi
missing "254 0.0.0.0/0" "254 ::/0" "254 10.40.0.0/16" "254 2001:db8:40::/48" "100 0.0.0.0/0"

echo "=== a reload that adds a mistake ==="
all=("254 0.0.0.0/0" "254 ::/0" "254 10.40.0.0/16" "254 2001:db8:40::/48" "100 0.0.0.0/0")
for turn in first second; do
  cp "$WORK/mistake.toml" "$WORK/a.toml"
  reload >"$WORK/reload.log" 2>&1 & client=$!
  missing "${all[@]}" "254 10.50.0.0/16"
  if wren show reload | grep -qx "state pending"; then pass "the $turn attempt is not complete"
  else fail "the $turn attempt is reported as complete"; fi
done
if kill -0 "$client" 2>/dev/null; then pass "its reload waits"; else fail "its reload has ended"; cat "$WORK/reload.log"; fi
cp "$WORK/ospf.toml" "$WORK/a.toml"
if reload >"$WORK/reload.log" 2>&1; then pass "the previous file is accepted"
else fail "the previous file is refused"; cat "$WORK/reload.log"; fi
if wait "$client"; then fail "the reload with the mistake succeeded"; else pass "the reload with the mistake failed"; fi
missing "${all[@]}"

echo "=== the uplink gets its address ==="
ip link set wan0 up; ip addr add 2001:db8:1::2/64 dev wan0 nodad; ip addr add 192.0.2.2/24 dev wan0
t0=$(now_ms)
back "IPv4 default" "$t0" -4 main default
back "IPv6 default" "$t0" -6 main default
missing "254 10.40.0.0/16" "254 2001:db8:40::/48" "100 0.0.0.0/0"

echo "=== the VRF link gets its address ==="
ip addr add 198.51.100.2/24 dev vrf0
t0=$(now_ms)
back "IPv4 default in VRF" "$t0" -4 100 default
missing "254 10.40.0.0/16" "254 2001:db8:40::/48"

echo "=== the tunnel comes up ==="
ip link add name tun0 type dummy; ip link set tun0 up; ip addr add 2001:db8:4::2/64 dev tun0 nodad
t0=$(now_ms)
back "route via tun0" "$t0" -4 main 10.40.0.0/16
back "IPv6 route via tun0" "$t0" -6 main 2001:db8:40::/48
missing
for _ in $(seq 1 100); do wren show reload | grep -qx "state converged" && break; sleep 0.01; done
wren show reload | grep -qx "state converged" || fail "the state is not converged"
kill -0 "$daemon" || fail "the daemon is gone"
exit "$bad"
EOF

export WREN WORK
rc=0
# PID 1 of the namespace: when it ends, everything it started ends with it.
timeout --kill-after=5 180 unshare -Urnm --pid --fork --kill-child --mount-proc \
  bash "$WORK/inner.sh" || rc=$?
if [[ $rc -ne 0 ]]; then echo '--- daemon log ---'; tail -n 100 "$WORK/a.log" || true; exit 1; fi
echo "startup with unreachable gateways smoke test: OK"
