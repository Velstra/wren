#!/usr/bin/env bash
# IS-IS on a link that gets its addresses after wren has started. Self-contained,
# rootless: it runs in throwaway namespaces (smoke_ns) and touches nothing of the host.
#
# Router B starts while its link to router A has no carrier, as after a boot with the
# neighbour switched off:
#   * link-local: the interface has its configured addresses, but no link-local one,
#     which the kernel assigns with the carrier;
#   * all: it has no address at all, as with a network manager that waits for the carrier.
# Then A comes up. Each router must get the routes to the dummy interface of the other
# into its kernel, IPv4 and IPv6, and pings between the dummies must be answered. A must
# also get those to the networks of another interface of B, stub0, which has its addresses
# only then. All that on a point-to-point link and on a LAN.
#
# Usage:  bash scripts/isis-late-address-smoke.sh [link-local|all]...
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

config() {  # N NETWORK-TYPE MORE-INTERFACES
  cat <<CONF
router-id = "10.254.0.$1"
[isis]
enabled = true
interfaces = ["link$1", "dummy0"$3]
system-id = "0000.0000.000$1"
area = "49.0001"
network-type = "$2"
hello-interval = 1
CONF
}

(($#)) || set -- link-local all
export WREN WORK
for type in point-to-point broadcast; do for late in "$@"; do
  echo "=== $type, late: $late ==="
  config 1 "$type" "" >"$WORK/1.toml"
  config 2 "$type" ', "stub0"' >"$WORK/2.toml"
  LATE="$late" smoke_ns bash -c '
    set -euo pipefail
    setsid unshare -n -- sleep 300 & B=$!
    smoke_wait_netns $B
    in_b() { nsenter -t $B -n "$@"; }
    ip link add link1 type veth peer name link2 netns $B
    dummy() {  # NAMESPACE N
      $1 ip link set lo up
      $1 ip link add dummy0 type dummy
      $1 ip addr add 10.254.0.$2/32 dev dummy0
      $1 ip addr add 2001:db8:254::$2/128 dev dummy0
      $1 ip link set dummy0 up
    }
    dummy env 1; dummy in_b 2
    addresses() {  # NAMESPACE N
      $1 ip addr add 10.0.0.$2/24 dev link$2
      $1 ip addr add 2001:db8::$2/64 dev link$2 nodad
    }
    start() { "$WREN" --config "$WORK/$1.toml" --backend kernel --socket "$WORK/$1.sock"; }
    export -f start

    in_b ip link add stub0 type dummy
    in_b ip link set stub0 up
    in_b ip link set link2 up
    [[ $LATE == all ]] || addresses in_b 2
    in_b bash -c "start 2" >"$WORK/2.log" 2>&1 &
    sleep 2
    out=$(in_b ip -6 -o addr show dev link2 scope link)
    [[ -z "$out" ]] || { echo "FAIL: link2 has a link-local address already: $out"; exit 1; }

    addresses env 1
    ip link set link1 up
    [[ $LATE == link-local ]] || { sleep 1; addresses in_b 2; }
    in_b ip addr add 10.99.0.1/24 dev stub0
    in_b ip addr add 2001:db8:99::1/64 dev stub0 nodad
    start 1 >"$WORK/1.log" 2>&1 &

    fail() {
      echo "FAIL: $*"
      echo "--- A"; ip route; ip -6 route; tail -n 15 "$WORK/1.log"
      echo "--- B"; in_b ip route; in_b ip -6 route; tail -n 15 "$WORK/2.log"
      exit 1
    }
    within() {  # SECONDS COMMAND...
      local end=$((SECONDS + $1)); shift
      until "$@"; do ((SECONDS < end)) || return 1; sleep 0.5; done
    }
    route() {  # NAMESPACE FAMILY PREFIX
      local out
      out=$($1 ip "$2" route show "$3" proto isis)
      [[ -n "$out" ]]
    }
    for f in -4:10.254.0. -6:2001:db8:254::; do
      within 30 route env ${f%%:*} ${f#*:}2 || fail "A has no route to ${f#*:}2"
      within 30 route in_b ${f%%:*} ${f#*:}1 || fail "B has no route to ${f#*:}1"
      within 10 ping -c 1 -W 1 -I ${f#*:}1 ${f#*:}2 >/dev/null || fail "no answer from ${f#*:}2"
    done
    for net in -4:10.99.0.0/24 -6:2001:db8:99::/64; do
      within 10 route env ${net%%:*} ${net#*:} || fail "A has no route to ${net#*:}"
    done
    echo "both routers have the routes of both families, and pings are answered"
  '
done; done
echo "isis late-address smoke test: OK"
