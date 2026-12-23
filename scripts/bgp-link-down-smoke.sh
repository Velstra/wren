#!/usr/bin/env bash
# BGP link down smoke test — which eBGP sessions end when a link goes down, and which must
# not. Self-contained, rootless: runs inside throwaway namespaces (`smoke_ns`) and never
# touches the host.
#
#   A ---- ab ---- B        B has 10.99.2.1 on lan0, which A reaches over ab, or over C
#    \            /         if ab is down. The hold time is 30 s.
#     `--- C ----'
#
# Checks, on A's side:
#   * the neighbour 10.99.2.1 is not directly connected, although `ebgp-multihop` is not
#     set: ab goes down, and the session stays up over C;
#   * the neighbour 10.1.2.2 on ab: an interruption of 200 ms ends the session, and it is
#     back soon;
#   * the same if the address on ab is configured with that of the neighbour (`peer`), and
#     only A ends the session;
#   * the same with `fast-external-failover = false` on both sides: the session survives.
#
# Usage:  bash scripts/bgp-link-down-smoke.sh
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

config() { # config AS PEER PEER_AS SETTINGS — on standard output
  printf 'router-id = "10.0.0.%s"\n[bgp]\nenabled = true\nlocal-as = 6500%s\nhold-time = 30\n' "$1" "$1"
  printf 'ebgp-require-policy = false\nnetwork = ["198.51.%s.0/24"]\n%b' "$1" "$4"
  printf '[[bgp.neighbor]]\naddress = "%s"\nremote-as = 6500%s\n' "$2" "$3"
}
config 1 10.99.2.1 2 '' >"$WORK/far.1"
config 2 10.1.2.1 1 '' >"$WORK/far.2"
printf 'update-source = "10.99.2.1"\n' >>"$WORK/far.2"
config 1 10.1.2.2 2 '' >"$WORK/near.1"
config 2 10.1.2.1 1 '' >"$WORK/near.2"
config 1 10.1.2.2 2 'fast-external-failover = false\n' >"$WORK/slow.1"
config 2 10.1.2.1 1 'fast-external-failover = false\n' >"$WORK/slow.2"

cat >"$WORK/inner.sh" <<'INNER'
set -euo pipefail
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
in_b() { nsenter -t "$BPID" -n "$@"; }
in_c() { nsenter -t "$CPID" -n "$@"; }
established() { grep -c "BGP session established" "$WORK/a.log" || true; }
route() { "$WREN" --socket "$WORK/a.sock" show bgp 2>/dev/null | grep -q "198.51.2.0/24"; }
await() { # await SECONDS COMMAND...
  local limit=$1 t0; shift
  t0=$(smoke_now_ms)
  until "$@"; do
    (($(smoke_now_ms) - t0 < limit * 1000)) || return 1
    sleep 0.05
  done
}
start() { # start CASE [CASE_OF_B]
  "$WREN" -c "$WORK/$1.1" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 & A=$!
  nsenter -t "$BPID" -n "$WREN" -c "$WORK/${2:-$1}.2" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 & B=$!
  await 30 route || fail "$1: no session"
  sleep 1
  # Both may have connected at the same time, and then there were two.
  before=$(established)
}
stop() {
  if ((bad)); then tail -n 25 "$WORK/a.log" "$WORK/b.log" | cut -c1-220; fi
  kill -TERM "$A" "$B"
  wait "$A" "$B" || true
}

unshare -n -- sleep 300 & BPID=$!
unshare -n -- sleep 300 & CPID=$!
sleep 0.3
for ns in "$$" "$BPID" "$CPID"; do
  nsenter -t "$ns" -n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 \
    net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.all.ignore_routes_with_linkdown=1 \
    net.ipv4.conf.default.ignore_routes_with_linkdown=1
  nsenter -t "$ns" -n ip link set lo up
done
ip link add ab type veth peer name ba netns "$BPID"
ip link add ac type veth peer name ca netns "$CPID"
in_b ip link add bc type veth peer name cb netns "$CPID"
in_b ip link add lan0 type dummy
ip addr add 10.1.2.1/24 dev ab; ip link set ab up
ip addr add 10.1.3.1/24 dev ac; ip link set ac up
in_b ip addr add 10.1.2.2/24 dev ba; in_b ip link set ba up
in_b ip addr add 10.2.3.2/24 dev bc; in_b ip link set bc up
in_b ip addr add 10.99.2.1/24 dev lan0; in_b ip link set lan0 up
in_c ip addr add 10.1.3.3/24 dev ca; in_c ip link set ca up
in_c ip addr add 10.2.3.3/24 dev cb; in_c ip link set cb up
# Whatever takes these paths when ab is down. The session keeps its address on ab.
ip route add 10.99.2.0/24 via 10.1.2.2 metric 10
ip route add 10.99.2.0/24 via 10.1.3.3 metric 20
in_b ip route add 10.1.2.1/32 via 10.2.3.3 metric 20
in_b ip route add 10.1.2.1/32 dev ba metric 10
in_c ip route add 10.99.2.0/24 via 10.2.3.2
in_c ip route add 10.1.2.1/32 via 10.1.3.1
export NO_COLOR=1 RUST_LOG=${RUST_LOG:-info}

start far
in_b ip link set ba down
# Longer than the hold time: it has to have moved to the other path.
sleep 35
if route && (($(established) == before)); then pass "a neighbour further away: the session stays up over C"
else fail "a neighbour further away: the session ended"; fi
in_b ip link set ba up
in_b ip route replace 10.1.2.1/32 dev ba metric 10
stop
sleep 1

blip() { in_b ip link set ba down; sleep 0.2; in_b ip link set ba up; in_b ip route replace 10.1.2.1/32 dev ba metric 10; }
# Two new ones if both connect at the same time, as at the start.
again() { (($(established) > before)) && route; }

start near
t0=$(smoke_now_ms)
blip
if await 20 again; then pass "directly connected, 200 ms: the session is new after $(($(smoke_now_ms) - t0)) ms"
else fail "directly connected, 200 ms: $(($(established) - before)) new session(s)"; fi
stop
sleep 1

ip addr flush dev ab
ip addr add 10.1.2.1 peer 10.1.2.2/32 dev ab
start near slow
blip
if await 20 again; then pass "directly connected with a peer address, 200 ms: the session is new"
else fail "directly connected with a peer address, 200 ms: $(($(established) - before)) new session(s)"; fi
stop
sleep 1

start slow
blip
sleep 35
if route && (($(established) == before)); then pass "without fast failover, 200 ms: the session survives"
else fail "without fast failover, 200 ms: the session ended"; fi
stop
exit "$bad"
INNER

export WREN WORK
smoke_ns --timeout 200 bash "$WORK/inner.sh" || { echo "BGP link down smoke test: FAIL"; exit 1; }
echo "BGP link down smoke test: OK"
