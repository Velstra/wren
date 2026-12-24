#!/usr/bin/env bash
# Link down behind a switch — only one end notices that the link is gone. The other keeps
# its neighbour as Full until the dead interval ends. Self-contained, rootless: runs inside
# throwaway namespaces (`smoke_ns`) and never touches the host.
#
#   A -- switch -- B        A pings B's address on lan0 every 20 ms, from its own address
#    \            /         on lan0. The path over C costs more.
#     `--- C ----'
#
# Checks, for OSPFv2 and OSPFv3:
#   * A loses the carrier, B does not: traffic is interrupted for less than a second, both
#     ways;
#   * the link returns, and the one to C is lost while the neighbour on the first is still
#     forming: that neighbour starts from the beginning, no route uses it before it is
#     Full, and the traffic returns well within the dead interval of 40 s.
#
# Usage:  bash scripts/link-down-switch-smoke.sh [ospf|ospf3...]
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

INNER="$WORK/inner.sh"
cat >"$INNER" <<'INNER'
set -euo pipefail
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
if [[ $PROTOCOL == ospf3 ]]; then
  NET=2001:db8:2::/64 TARGET=2001:db8:2::1 SOURCE=2001:db8:1::1 IP="ip -6"
else
  NET=10.99.2.0/24 TARGET=10.99.2.1 SOURCE=10.99.1.1 IP="ip -4"
fi
in_b() { nsenter -t "$BPID" -n "$@"; }
in_c() { nsenter -t "$CPID" -n "$@"; }
in_switch() { nsenter -t "$SPID" -n "$@"; }
via() { $IP route show "$NET" | grep -q "dev $1"; }
# state NODE INTERFACE — of the neighbour there; "none" without one.
state() {
  "$WREN" --socket "$WORK/$1.sock" show "$PROTOCOL" neighbors |
    awk -v i="$2" '{for (n = 1; n < NF; n++) if ($n == "dev" && $(n + 1) == i) s = $NF} END {print s ? s : "none"}'
}
await() { # await WHAT SECONDS COMMAND...
  local what=$1 limit=$2 t0; shift 2
  t0=$(smoke_now_ms)
  while (($(smoke_now_ms) - t0 <= limit * 1000)); do
    if "$@"; then pass "$what after $(($(smoke_now_ms) - t0)) ms"; return; fi
    sleep 0.05
  done
  fail "$what: not within $limit s"
}
ready() {
  [[ $(state 1 ab) == Full && $(state 1 ac) == Full && $(state 2 bc) == Full ]] && via ab &&
    ping -n -q -c 1 -W 1 -I "$SOURCE" "$TARGET" >/dev/null 2>&1
}
gap() { # the longest time without a reply in the ping output, up to its end
  awk -F'[][]' -v end="$1" '
    /bytes from/ { if (last && $2 - last > max) max = $2 - last; last = $2 }
    END { if (end - last > max) max = end - last; printf "%d", max * 1000 }' "$WORK/ping"
}
pinging() { LC_ALL=C ping -n -D -i 0.02 -w "$1" -I "$SOURCE" "$TARGET" >"$WORK/ping" 2>&1 & PING=$!; }
setup() { # setup NODE — common settings, in its namespace
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 \
    net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.default.keep_addr_on_down=1
  ip link set lo up
  ip link add lan0 type dummy
  ip link set lan0 up
  ip addr add "10.99.$1.1/24" dev lan0
  ip addr add "2001:db8:$1::1/64" dev lan0
}
export -f setup

unshare -n -- sleep 300 & BPID=$!
unshare -n -- sleep 300 & CPID=$!
unshare -n -- sleep 300 & SPID=$!
sleep 0.3
setup 1; in_b bash -c "setup 2"; in_c bash -c "setup 3"
in_switch ip link add br0 type bridge
in_switch ip link set br0 up
# With its own number: the kernel can take up to a second to report the loss of the carrier on
# a veth that has the same number as its peer in the other namespace.
ip link add ab index 100 type veth peer name porta netns "$SPID"
in_b ip link add ba type veth peer name portb netns "$SPID"
for port in porta portb; do in_switch ip link set "$port" master br0 up; done
ip link add ac type veth peer name ca netns "$CPID"
in_b ip link add bc type veth peer name cb netns "$CPID"
ip link set ab up; ip link set ac up
in_b ip link set ba up; in_b ip link set bc up; in_c ip link set ca up; in_c ip link set cb up
ip addr add 10.1.2.1/24 dev ab; in_b ip addr add 10.1.2.2/24 dev ba
ip addr add 10.1.3.1/24 dev ac; in_c ip addr add 10.1.3.3/24 dev ca
in_b ip addr add 10.2.3.2/24 dev bc; in_c ip addr add 10.2.3.3/24 dev cb

export NO_COLOR=1 RUST_LOG=${RUST_LOG:-info}
start() { "$@" >"$WORK/$node.log" 2>&1 & }
node=1; start "$WREN" -c "$WORK/1.toml" --backend kernel --socket "$WORK/1.sock"
node=2; start nsenter -t "$BPID" -n "$WREN" -c "$WORK/2.toml" --backend kernel --socket "$WORK/2.sock"
node=3; start in_c "$WREN" -c "$WORK/3.toml" --backend kernel --socket "$WORK/3.sock"
await "the direct path is used and the other is ready" 90 ready
# Full is not enough for the other path. A router gets the old Router-LSA of its neighbour in
# the exchange and the one with the new link right after it. It refuses the second one within
# a second of the first (MinLSArrival), and has it when it is sent again after 5 seconds.
sleep 7

pinging 5
sleep 1
in_switch ip link set porta down
sleep 1.5
if [[ $(state 2 ba) == Full ]]; then pass "B still has A as a neighbour there"
else fail "B noticed the failure as well: the test does not show what it should"; fi
wait "$PING" || true
ms=$(gap "$(date +%s.%N)")
if ((ms < 1000)); then pass "A loses the carrier: no reply for $ms ms"
else fail "A loses the carrier: no reply for $ms ms"; fi
if via ac; then pass "the other path is used"; else fail "not the other path"; $IP route show "$NET"; fi

# The link returns; the other one goes as soon as A is on the first again.
pinging 40
in_switch ip link set porta up
again() { [[ $(grep -c "up (proto 89) interface=ab " "$WORK/1.log") == 2 ]]; }
await "A is on the first link again" 5 again
first=$(state 1 ab)
in_c ip link set ca down
if [[ $first != Full ]]; then pass "the neighbour starts again: $first"
else fail "the neighbour is Full at once"; fi
early=0 seen=$first
t0=$(smoke_now_ms)
while (($(smoke_now_ms) - t0 < 20000)); do
  # The route first: the neighbour can become Full between the two.
  if via ab; then used=1; else used=0; fi
  now=$(state 1 ab)
  [[ $now == "${seen##* }" ]] || seen+=" $now"
  if ((used)) && [[ $now != Full ]]; then early=1; fi
  if [[ $now == Full ]] && ((used)); then break; fi
  sleep 0.02
done
echo "states: $seen"
if ((early)); then fail "a route uses the neighbour before it is Full"
else pass "no route uses the neighbour before it is Full"; fi
# B drops an LSA that follows the one before within a second (MinLSArrival), and has it when
# A sends it again after 5 seconds.
back() { ping -n -q -c 1 -W 1 -I "$SOURCE" "$TARGET" >/dev/null 2>&1; }
await "the traffic is back" 10 back
echo "$(($(smoke_now_ms) - t0)) ms after the other link was lost"
(($(smoke_now_ms) - t0 < 30000)) || fail "that took too long"
kill -INT "$PING" 2>/dev/null || true

if ((bad)); then
  $IP route
  for node in 1 2 3; do echo "--- $node"; tail -n 60 "$WORK/$node.log"; done
fi
exit "$bad"
INNER

export WREN
status=0
declare -A runs
PROTOCOLS="${*:-ospf ospf3}"
for p in $PROTOCOLS; do
  export WORK_P="$WORK/$p"
  mkdir "$WORK_P"
  n=0
  for links in '"ab", "ac"' '"ba", "bc"' '"ca", "cb"'; do
    n=$((n + 1))
    printf 'router-id = "10.0.0.%s"\n[%s]\nenabled = true\nnetwork-type = "point-to-point"\ninterfaces = ["lan0", %s]\n' \
      "$n" "$p" "$links" >"$WORK_P/$n.toml"
  done
  WORK="$WORK_P" PROTOCOL="$p" smoke_ns --timeout 200 bash "$INNER" >"$WORK_P.out" 2>&1 &
  runs[$p]=$!
done
for p in $PROTOCOLS; do
  wait "${runs[$p]}" || status=1
  echo "##### $p"
  cat "$WORK/$p.out"
done
((status == 0)) || { echo "link down behind a switch smoke test: FAIL"; exit 1; }
echo "link down behind a switch smoke test: OK"
