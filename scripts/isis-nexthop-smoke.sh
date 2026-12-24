#!/usr/bin/env bash
# IS-IS next hops in the kernel: the neighbour's address on the outgoing link, one
# next hop per parallel link, and the default route of a level-1 router only.
# Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. IS-IS uses an AF_PACKET
# (802.2 LLC) socket per interface, which needs CAP_NET_RAW — held by the
# netns-root inside `unshare -Urn`.
#
# Topology:
#   A (l1l2, area 49.0001) ==two links, level 2== B (l1l2, area 49.0002) --level 1-- C (l1)
#   10.0.1.0/24 and 10.0.2.0/24 between A and B, 10.0.3.0/24 between B and C.
#   Each router also has 10.254.0.N/32 and 2001:db8:254::N/128 on a dummy interface,
#   which its LSP lists among its interface addresses.
#
# On point-to-point links and on LANs in turn:
#   * A's kernel routes to B's and C's dummy have exactly the two next hops on the
#     two links, in both families, and nothing else;
#   * C has a default route through B, A and B have none;
#   * pings from dummy to dummy are answered over every hop, in both families;
#   * B's routes to A's dummy use A's link-local address on both links, although A only
#     gets the one on the second link after it was started;
#   * with one link gone the routes keep the other one, and pings still work.
#
# Usage:  bash scripts/isis-nexthop-smoke.sh [point-to-point|broadcast]...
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

# config N LEVEL AREA TYPE INTERFACES
config() {
  cat <<CONF
router-id = "10.254.0.$1"
[isis]
enabled = true
interfaces = [$5]
system-id = "0000.0000.000$1"
area = "$3"
level = "$2"
network-type = "$4"
hello-interval = 1
CONF
}

(($#)) || set -- point-to-point broadcast
export WREN WORK
for type in "$@"; do
  echo "=== $type ==="
  config 1 l1l2 49.0001 "$type" '"ab1", "ab2", "dummy0"' >"$WORK/a.toml"
  config 2 l1l2 49.0002 "$type" '"ba1", "ba2", "bc", "dummy0"' >"$WORK/b.toml"
  config 3 l1 49.0002 "$type" '"cb", "dummy0"' >"$WORK/c.toml"
  smoke_ns bash -c '
    set -euo pipefail
    setsid unshare -n -- sleep 300 & B=$!
    setsid unshare -n -- sleep 300 & C=$!
    smoke_wait_netns $B $C
    in_b() { nsenter -t $B -n "$@"; }
    in_c() { nsenter -t $C -n "$@"; }
    ip link add ab1 type veth peer name ba1 netns $B
    ip link add ab2 type veth peer name ba2 netns $B
    in_b ip link add bc type veth peer name cb netns $C
    in_b sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

    # up NAMESPACE N DEV=NET...: addresses 10.0.NET.N/24 and 2001:db8:NET::N/64
    up() {
      local run=$1 n=$2 link; shift 2
      $run ip link set lo up
      $run ip link add dummy0 type dummy
      $run ip addr add 10.254.0.$n/32 dev dummy0
      $run ip addr add 2001:db8:254::$n/128 dev dummy0
      $run ip link set dummy0 up
      for link in "$@"; do
        $run ip addr add 10.0.${link#*=}.$n/24 dev ${link%=*}
        $run ip addr add 2001:db8:${link#*=}::$n/64 dev ${link%=*} nodad
        $run ip link set ${link%=*} up
      done
    }
    up env 1 ab1=1 ab2=2
    up in_b 2 ba1=1 ba2=2 bc=3
    up in_c 3 cb=3
    sleep 2
    ip -6 addr flush dev ab2 scope link

    nsenter -t $B -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 & WB=$!
    nsenter -t $C -n "$WREN" --config "$WORK/c.toml" --backend kernel --socket "$WORK/c.sock" >"$WORK/c.log" 2>&1 & WC=$!
    "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 & WA=$!

    fail() {
      echo "FAIL: $*"
      echo "--- A"; ip route; ip -6 route; tail -n 15 "$WORK/a.log"
      echo "--- C"; in_c ip route; in_c ip -6 route
      kill $WA $WB $WC $B $C 2>/dev/null || true
      exit 1
    }
    # The gateways and devices of one of the routes of A, one per line, sorted.
    hops() {
      local out
      out=$(ip $1 route show $2)
      grep -oE "via [^ ]+ +dev [^ ]+" <<<"$out" | tr -s " " | sort || true
    }
    # within SECONDS COMMAND...
    within() {
      local end=$((SECONDS + $1)); shift
      until "$@"; do ((SECONDS < end)) || return 1; sleep 0.5; done
    }
    ll() { local out; out=$(in_b ip -6 -o addr show dev $1 scope link); awk "{sub(/\/.*/, \"\", \$4); print \$4}" <<<"$out"; }

    # routes_are LINK...: every far prefix is reached over exactly these links
    routes_are() {
      local n net v4="" v6=""
      for n in "$@"; do
        v4+="via 10.0.$n.2 dev ab$n"$'"'\n'"'
        v6+="via ${LL[$n]} dev ab$n"$'"'\n'"'
      done
      v4=$(sort <<<"${v4%$'"'\n'"'}"); v6=$(sort <<<"${v6%$'"'\n'"'}")
      for net in 10.254.0.2 10.254.0.3 10.0.3.0/24; do [[ "$(hops -4 $net)" == "$v4" ]] || return 1; done
      for net in 2001:db8:254::2 2001:db8:254::3 2001:db8:3::/64; do [[ "$(hops -6 $net)" == "$v6" ]] || return 1; done
    }
    LL=("" "$(ll ba1)" "$(ll ba2)")
    pings() {
      ping -c 2 -i 0.2 -W 1 -I 10.254.0.1 10.254.0.$1 && ping -6 -c 2 -i 0.2 -W 1 -I 2001:db8:254::1 2001:db8:254::$1
    } >/dev/null 2>&1

    within 10 grep -q "IS-IS listening.*ab2" "$WORK/a.log" || fail "A does not run IS-IS on ab2"
    sleep 1
    ip addr add fe80::a2/64 dev ab2
    within 40 routes_are 1 2 || fail "A does not reach B and C over both links"
    echo "both links are next hops, in both families"
    back_is() {
      local out
      out=$(in_b ip -6 route show 2001:db8:254::1)
      [[ "$out" == *"via fe80::a2 dev ba2"* && "$out" == *"dev ba1"* ]]
    }
    within 20 back_is || fail "B does not use the late link-local address: $(in_b ip -6 route show 2001:db8:254::1)"
    echo "a link-local address that appears later is announced"
    c_default() {
      local v4 v6
      v4=$(in_c ip route show default); v6=$(in_c ip -6 route show default)
      [[ "$v4" == *"via 10.0.3.2 dev cb"* && "$v6" == *"via fe80::"*"dev cb"* ]]
    }
    within 20 c_default || fail "C has no default route through B"
    for run in env in_b; do
      [[ -z "$($run ip route show default)$($run ip -6 route show default)" ]] || fail "an attached router has a default route ($run)"
    done
    echo "the level-1 router alone has a default route"
    for n in 2 3; do within 10 pings $n || fail "no answer from router $n"; done
    echo "pings from dummy to dummy are answered"

    ip link set ab1 down
    within 20 routes_are 2 || fail "the routes do not move to the link that is left"
    for n in 2 3; do within 10 pings $n || fail "no answer from router $n over one link"; done
    echo "with one link down the other one is used"
    kill $WA $WB $WC $B $C 2>/dev/null || true
    exit 0
  '
done
echo "isis next-hop smoke test: OK"
