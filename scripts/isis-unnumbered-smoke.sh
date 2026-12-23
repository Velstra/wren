#!/usr/bin/env bash
# IPv4 routes of IS-IS over unnumbered point-to-point links, in the kernel.
# Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. IS-IS uses an AF_PACKET
# (802.2 LLC) socket per interface, which needs CAP_NET_RAW — held by the
# netns-root inside `unshare -Urn`.
#
# Topology: A --p2p-- B --p2p-- C. Router N has 10.255.0.N/32 on a dummy interface.
# Nobody adds a route by hand. The cases differ in the addresses on the links:
#   both       each router has its 10.255.0.N/32 on its links as well
#   bare       the links have no IPv4 address at all
#   one-side   A and C have 10.0.1.1/24 and 10.0.2.3/24, B only its 10.255.0.2/32
#   vrf        as `both`, with all interfaces of every router in a VRF
#
# In each case
#   * A has a route to the dummy of C through the address of B, marked onlink, and
#     gets answers from C;
#   * the router leaves the installed route alone: it reads back what it wrote;
#   * A comes back after a kill -9, with the route of its former self in the kernel;
#   * the route goes when B dies.
#
# Usage:  bash scripts/isis-unnumbered-smoke.sh [both|bare|one-side|vrf]...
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

# config N INTERFACES VRF
config() {
  echo "router-id = \"10.255.0.$1\""
  [[ -z $3 ]] || printf '[[vrf]]\nname = "%s"\ntable = 100\n' "$3"
  cat <<CONF
[isis]
enabled = true
interfaces = [$2, "dummy0"]
system-id = "0000.0000.000$1"
area = "49.0001"
level = "l2"
network-type = "point-to-point"
hello-interval = 1
CONF
  [[ -z $3 ]] || echo "vrf = \"$3\""
}

export WREN WORK
run_case() {
  local case=$1 vrf=""
  [[ $case != vrf ]] || vrf=blue
  mkdir "$WORK/$case"
  config 1 '"ab"' "$vrf" >"$WORK/$case/1.toml"
  config 2 '"ba", "bc"' "$vrf" >"$WORK/$case/2.toml"
  config 3 '"cb"' "$vrf" >"$WORK/$case/3.toml"
  smoke_ns --timeout 120 bash -c '
    set -euo pipefail
    case=$1 vrf=$2 dir=$WORK/$1
    NS=("") PID=("")
    for n in 1 2 3; do setsid unshare -n -- sleep 200 & NS+=($!); done
    smoke_wait_netns "${NS[@]:1}"
    in_r() { local n=$1; shift; nsenter -t "${NS[$n]}" -n "$@"; }
    in_r 1 ip link add ab type veth peer name ba netns "${NS[2]}"
    in_r 2 ip link add bc type veth peer name cb netns "${NS[3]}"
    # up N DEV...: with the addresses of this case
    up() {
      local n=$1 dev; shift
      in_r $n ip link set lo up
      in_r $n ip link add dummy0 type dummy
      [[ -z $vrf ]] || { in_r $n ip link add $vrf type vrf table 100; in_r $n ip link set $vrf up; }
      for dev in dummy0 "$@"; do
        [[ -z $vrf ]] || in_r $n ip link set $dev master $vrf
        case $case:$dev in
          *:dummy0 | both:* | vrf:* | one-side:b*) in_r $n ip addr add 10.255.0.$n/32 dev $dev ;;
          one-side:ab) in_r $n ip addr add 10.0.1.1/24 dev $dev ;;
          one-side:cb) in_r $n ip addr add 10.0.2.3/24 dev $dev ;;
        esac
        in_r $n ip link set $dev up
      done
      in_r $n sysctl -qw net.ipv4.ip_forward=1
    }
    up 1 ab; up 2 ba bc; up 3 cb
    sleep 1

    start() {
      nsenter -t "${NS[$1]}" -n "$WREN" --config "$dir/$1.toml" --backend kernel \
        --socket "$dir/$1.sock" >>"$dir/$1.log" 2>&1 & PID[$1]=$!
    }
    die() { kill -KILL "${PID[$1]}"; wait "${PID[$1]}" 2>/dev/null || true; }
    table=main; [[ -z $vrf ]] || table=100
    fail() {
      echo "FAIL: $case: $*"
      in_r 1 ip route show table $table; tail -n 15 "$dir/1.log"
      exit 1
    }
    within() { local end=$((SECONDS + $1)); shift; until "$@"; do ((SECONDS < end)) || return 1; sleep 0.3; done; }
    has_route() {
      local route; route=$(in_r 1 ip route show table $table 10.255.0.3)
      [[ "$route" == "10.255.0.3 via 10.255.0.2 dev ab proto isis "*onlink* ]]
    }
    no_route() { ! grep -q "proto isis" <<<"$(in_r 1 ip route show table $table)"; }
    answered() { in_r 1 ping -c1 -W1 -I "${vrf:-10.255.0.1}" 10.255.0.3 >/dev/null 2>&1; }

    start 1; start 2; start 3
    within 20 has_route || fail "no route to C over the address of B"
    within 10 answered || fail "no answer from C"
    # The router compares the kernel with its own table every 15 s.
    sleep 2
    in_r 1 timeout 17 ip -4 monitor route >"$dir/monitor" || true
    [[ ! -s "$dir/monitor" ]] || { cat "$dir/monitor"; fail "the routes are written again"; }
    die 1
    has_route || fail "the route is gone with the router"
    start 1
    sleep 4
    within 20 has_route || fail "no route after a restart"
    within 10 answered || fail "no answer from C after a restart"
    die 2
    within 10 no_route || fail "the routes outlive B"
    echo "$case: OK"
  ' smoke "$case" "$vrf"
}

(($#)) || set -- both bare one-side vrf
runs=()
for case in "$@"; do run_case "$case" & runs+=($!); done
status=0
for run in "${runs[@]}"; do wait "$run" || status=1; done
((status == 0)) || exit 1
echo "isis unnumbered smoke test: OK"
