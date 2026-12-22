#!/usr/bin/env bash
# Prefixes that two IS-IS level-1-2 routers leak in both directions disappear when
# their router is gone (RFC 5302). Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. IS-IS uses an AF_PACKET
# (802.2 LLC) socket per interface, which needs CAP_NET_RAW — held by the
# netns-root inside `unshare -Urn`.
#
# Topology (point-to-point links, a square):
#
#        /--level 1-- P (l1l2) --level 2--\
#   X (l1)                                 B (l2, another area)
#        \--level 1-- Q (l1l2) --level 2--/
#
# X has 10.100.0.0/24 and B 10.200.0.0/24; P and Q leak both ways. Then
#   * X and B reach each other over both, and P and Q reach X over level 1 and B over
#     level 2, not through each other;
#   * when P loses its link to B, it reaches B through X and Q, over the prefix that Q
#     leaked down, and does not leak that up again;
#   * when B dies, and then X, no router keeps a route to their prefixes, although each
#     of P and Q also hears them from the other.
#
# Usage:  bash scripts/isis-leak-withdraw-smoke.sh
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

# config N LEVEL AREA INTERFACES
config() {
  cat <<CONF
router-id = "10.0.0.$1"
[isis]
enabled = true
interfaces = [$4]
system-id = "0000.0000.000$1"
area = "$3"
level = "$2"
network-type = "point-to-point"
hello-interval = 1
l2-to-l1-leaking = true
CONF
}
config 1 l1 49.0001 '"xp", "xq", "dummy0"' >"$WORK/x.toml"
config 2 l1l2 49.0001 '"px", "pb"' >"$WORK/p.toml"
config 3 l1l2 49.0001 '"qx", "qb"' >"$WORK/q.toml"
config 4 l2 49.0002 '"bp", "bq", "dummy0"' >"$WORK/b.toml"

export WREN WORK
smoke_ns --timeout 200 bash -c '
  set -euo pipefail
  declare -A NS PID
  for r in x p q b; do setsid unshare -n -- sleep 300 & NS[$r]=$!; done
  smoke_wait_netns "${NS[@]}"
  in_r() { local r=$1; shift; nsenter -t "${NS[$r]}" -n "$@"; }
  # link A B NET: A is .1 and B .2; the interfaces are named ab and ba
  link() {
    in_r $1 ip link add $1$2 type veth peer name $2$1 netns "${NS[$2]}"
    in_r $1 ip addr add 10.0.$3.1/24 dev $1$2; in_r $2 ip addr add 10.0.$3.2/24 dev $2$1
    in_r $1 ip link set $1$2 up; in_r $2 ip link set $2$1 up
  }
  link x p 1; link x q 2; link p b 3; link q b 4
  for r in x b; do in_r $r ip link add dummy0 type dummy; done
  in_r x ip addr add 10.100.0.1/24 dev dummy0; in_r b ip addr add 10.200.0.1/24 dev dummy0
  for r in x b; do in_r $r ip link set dummy0 up; done
  for r in x p q b; do in_r $r sysctl -qw net.ipv4.ip_forward=1; done
  sleep 1
  for r in x p q b; do
    nsenter -t "${NS[$r]}" -n "$WREN" --config "$WORK/$r.toml" --backend kernel --socket "$WORK/$r.sock" >"$WORK/$r.log" 2>&1 & PID[$r]=$!
  done

  fail() {
    echo "FAIL: $*"
    for r in x p q b; do echo "--- $r"; in_r $r ip route show proto isis; done
    exit 1
  }
  within() { local end=$((SECONDS + $1)); shift; until "$@"; do ((SECONDS < end)) || return 1; sleep 0.5; done; }
  # The gateways of the route of a router to a prefix, sorted, on one line.
  via() { { in_r $1 ip route show $2 | grep -oE "via [0-9.]+" | cut -c5- | sort | paste -sd" "; } || true; }
  to_b=10.200.0.0/24 to_x=10.100.0.0/24
  all_up() {
    [[ "$(via x $to_b)" == "10.0.1.2 10.0.2.2" && "$(via b $to_x)" == "10.0.3.1 10.0.4.1" &&
      "$(via p $to_x)" == 10.0.1.1 && "$(via q $to_x)" == 10.0.2.1 &&
      "$(via p $to_b)" == 10.0.3.2 && "$(via q $to_b)" == 10.0.4.2 ]]
  }
  within 40 all_up || fail "not every router has the routes of the shortest paths"
  echo "leaked in both directions, over both level-1-2 routers"

  detour() { [[ "$(via p $to_b)" == 10.0.1.1 && "$(via x $to_b)" == 10.0.2.2 ]]; }
  in_r p ip link set pb down
  within 20 detour || fail "P does not reach B through X"
  sleep 3
  detour || fail "the detour of P does not last"
  in_r x ping -c1 -W2 -I 10.100.0.1 10.200.0.1 >/dev/null || fail "no answer from B"
  echo "a prefix leaked down is used as the last resort"
  in_r p ip link set pb up; in_r p ip addr replace 10.0.3.1/24 dev pb
  within 20 all_up || fail "the routes do not come back"

  nobody_reaches() { local r; for r in x p q b; do [[ $r == "$2" || -z "$(via $r $1)" ]] || return 1; done; }
  kill -KILL "${PID[b]}"
  within 15 nobody_reaches $to_b b || fail "a route to the prefix of B outlives it"
  sleep 3
  nobody_reaches $to_b b || fail "a route to the prefix of B comes back"
  echo "the prefix of B is gone"
  nsenter -t "${NS[b]}" -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 & PID[b]=$!
  within 30 all_up || fail "the routes do not come back with B"
  kill -KILL "${PID[x]}"
  within 15 nobody_reaches $to_x x || fail "a route to the prefix of X outlives it"
  sleep 3
  nobody_reaches $to_x x || fail "a route to the prefix of X comes back"
  echo "the prefix of X is gone"
  exit 0
'
echo "isis leak withdrawal smoke test: OK"
