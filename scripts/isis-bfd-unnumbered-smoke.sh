#!/usr/bin/env bash
# IS-IS with BFD over two parallel unnumbered links: each link has a session of its own.
# Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. IS-IS uses an AF_PACKET
# (802.2 LLC) socket per interface, which needs CAP_NET_RAW — held by the
# netns-root inside `unshare -Urn`.
#
# Topology: A ==(two point-to-point links)== B. Router N has 10.255.0.N/32 on a dummy
# interface and on both links. Each link goes through a bridge; with the bridge down
# nothing arrives any more, but both ends keep their carrier, so only BFD can notice.
#
#   * the kernel of A uses both links to the dummy of B;
#   * one link breaks: A drops the neighbour on it long before its holding time of 30 s,
#     keeps the one on the other link, and gets answers from B over that.
# Then the same with the other link. Last, B comes back without IPv6 on the links: both
# ends have to use IPv4 for BFD then, with one session for the two links.
#
# Usage:  bash scripts/isis-bfd-unnumbered-smoke.sh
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

for n in 1 2; do
  cat >"$WORK/$n.toml" <<CONF
router-id = "10.255.0.$n"
[bfd]
min-tx = 200
min-rx = 200
detect-mult = 5
[isis]
enabled = true
interfaces = ["link1", "link2", "dummy0"]
system-id = "0000.0000.000$n"
area = "49.0001"
level = "l2"
network-type = "point-to-point"
hello-interval = 10
bfd = true
CONF
done

export WREN WORK
smoke_ns --timeout 230 bash -c '
  set -euo pipefail
  NS=("")
  for n in 1 2; do setsid unshare -n -- sleep 220 & NS+=($!); done
  smoke_wait_netns "${NS[@]:1}"
  in_r() { local n=$1; shift; nsenter -t "${NS[$n]}" -n "$@"; }
  sysctl -qw net.ipv6.conf.default.disable_ipv6=1
  for link in 1 2; do
    ip link add br$link type bridge
    for n in 1 2; do
      ip link add port$link$n type veth peer name link$link netns "${NS[$n]}"
      ip link set port$link$n master br$link up
    done
    ip link set br$link up
  done
  for n in 1 2; do
    in_r $n ip link set lo up
    in_r $n ip link add dummy0 type dummy
    for dev in dummy0 link1 link2; do
      in_r $n ip addr add 10.255.0.$n/32 dev $dev
      in_r $n ip link set $dev up
    done
  done
  sleep 2
  start() {
    nsenter -t "${NS[$1]}" -n "$WREN" --config "$WORK/$1.toml" --backend kernel \
      --socket "$WORK/$1.sock" >"$WORK/$1.log" 2>&1 &
  }
  start 1
  start 2; B=$!

  show() { "$WREN" --socket "$WORK/1.sock" show "$@" 2>/dev/null || true; }
  fail() {
    echo "FAIL: $*"
    show isis neighbors; show bfd; in_r 1 ip route; tail -n 15 "$WORK/1.log"
    exit 1
  }
  within() { local end=$((SECONDS + $1)); shift; until "$@"; do ((SECONDS < end)) || return 1; sleep 0.2; done; }
  nbr_up() { grep -q "dev link$1 .*state Up" <<<"$(show isis neighbors)"; }
  nbr_gone() { ! nbr_up $1; }
  sessions_up() { [[ $(grep -cw Up <<<"$(show bfd)") == 2 ]]; }
  both_used() {
    local route; route=$(in_r 1 ip route show 10.255.0.2 proto isis)
    [[ "$route" == *"dev link1 "* && "$route" == *"dev link2 "* ]]
  }
  only_used() { [[ "$(in_r 1 ip route show 10.255.0.2 proto isis)" == *"via 10.255.0.2 dev link$1 "* ]] && ! both_used; }
  answered() { in_r 1 ping -c1 -W1 -I 10.255.0.1 10.255.0.2 >/dev/null 2>&1; }

  for broken in 2 1; do
    other=$((3 - broken))
    within 40 both_used || fail "A does not use both links"
    within 20 sessions_up || fail "there are not two BFD sessions"
    ip link set br$broken down
    within 5 nbr_gone $broken || fail "link $broken is broken, and its neighbour stays"
    nbr_up $other || fail "link $broken is broken, and the neighbour on link $other is gone"
    within 5 only_used $other || fail "the route is not over link $other alone"
    within 5 answered || fail "no answer over link $other"
    sleep 3
    nbr_up $other || fail "the neighbour on link $other did not stay"
    ip link set br$broken up
    echo "link $broken broken: OK"
  done

  kill $B; wait $B || true
  for link in link1 link2; do in_r 2 sysctl -qw net.ipv6.conf.$link.disable_ipv6=1; done
  within 40 nbr_gone 1 && within 40 nbr_gone 2 || fail "B stopped, and its neighbours stay"
  start 2
  over_v4() { grep -q "^10.255.0.2 .*Up" <<<"$(show bfd)"; }
  within 40 over_v4 || fail "B has no IPv6, and there is no BFD session over IPv4"
  echo "IPv6 at one end only: OK"
'
echo "isis BFD on parallel unnumbered links smoke test: OK"
