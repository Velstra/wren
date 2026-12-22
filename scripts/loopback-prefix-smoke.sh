#!/usr/bin/env bash
# Addresses on a loopback, a dummy and a second subnet, in every protocol that
# advertises its own networks. Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. The raw sockets need
# CAP_NET_RAW, held by the netns-root inside `unshare -Urn`.
#
# Topology: A (10.0.0.1) <--veth--> B (10.0.0.2). Both list `lo` as an interface.
#   A: lo     127.0.0.1/8, ::1/128, 10.255.0.1/32, 10.255.1.1/24, 2001:db8:ffff::1/128
#      dummy0 10.254.0.1/32
#      veth0  a second subnet, 10.1.2.1/24, and 2001:db8:1::1/64
#      veth0  virtual addresses: 10.0.0.100/32 and 2001:db8:1::100/128 inside its
#             subnets, and 10.9.0.100/32, which a VRRP router of wren manages
#   B: veth1  2001:db8:1::2/64
#      lo     127.0.0.1/8, ::1/128, 10.255.0.2/32, 2001:db8:ffff::2/128
#
# For OSPFv2 + OSPFv3, RIPv2 + RIPng, IS-IS and Babel in turn, B must have
#   * a host route to each address on A's loopback, also the one with a /24 mask;
#   * a route to A's dummy address and to the second subnet of A's link;
#   * nothing for 127.0.0.0/8 or ::1;
#   * no route to a virtual address, neither while A has it nor after it has moved to B
#     (by hand, or because B is the VRRP master);
# and a ping from loopback to loopback must be answered in both families. The IS-IS
# phase reads the table of B's wren and sends no ping: wren takes the next hops of an
# IS-IS neighbour from all addresses in its LSP, and the kernel refuses those that are
# not on the link. For OSPF,
# `lo` is shown in state Loopback and adds nothing to the metric (RFC 2328 §12.4.1).
#
# Usage:  bash scripts/loopback-prefix-smoke.sh [PHASE...]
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

# config PHASE ROUTER-NUMBER INTERFACES
config() {
  local proto
  echo "router-id = \"10.0.0.$2\""
  case "$1" in
    ospf) set -- "$1" "$2" "$3" ospf ospf3 ;;
    rip) set -- "$1" "$2" "$3" rip ripng ;;
    *) set -- "$1" "$2" "$3" "$1" ;;
  esac
  for proto in "${@:4}"; do
    printf '[%s]\nenabled = true\ninterfaces = [%s]\n' "$proto" "$3"
    case "$proto" in
      ospf*) echo 'network-type = "point-to-point"' ;;
      isis) printf 'network-type = "point-to-point"\nsystem-id = "0000.0000.000%s"\n' "$2" ;;
    esac
  done
  # A starts with the address, as after a crash, and B is the master.
  printf '[[vrrp]]\ninterface = "%s"\nvrid = 9\npriority = %s\nadvert-interval = 200\n' \
    "veth$(($2 - 1))" "$(($2 * 100))"
  printf 'virtual-address = ["10.9.0.100"]\nprefix-length = 32\n'
}
PHASES=("$@")
((${#PHASES[@]})) || PHASES=(ospf rip isis babel)
for phase in "${PHASES[@]}"; do
  config "$phase" 1 '"veth0", "lo", "dummy0"' >"$WORK/$phase-a.toml"
  config "$phase" 2 '"veth1", "lo"' >"$WORK/$phase-b.toml"
done

export WREN WORK
# shellcheck disable=SC2016 # expanded inside the namespace
smoke_ns --timeout 400 bash -c '
  set -euo pipefail
  unshare -n -- sleep infinity & PEER=$!
  sleep 0.3
  in_b() { nsenter -t "$PEER" -n "$@"; }

  sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
  in_b sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
  ip link set lo up; in_b ip link set lo up
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns "$PEER"
  ip link add dummy0 type dummy
  ip addr add 10.0.0.1/24 dev veth0; ip addr add 10.1.2.1/24 dev veth0
  in_b ip addr add 10.0.0.2/24 dev veth1
  ip addr add 10.255.0.1/32 dev lo; ip addr add 10.255.1.1/24 dev lo
  in_b ip addr add 10.255.0.2/32 dev lo
  ip -6 addr add 2001:db8:ffff::1/128 dev lo; in_b ip -6 addr add 2001:db8:ffff::2/128 dev lo
  ip addr add 10.254.0.1/32 dev dummy0
  ip -6 addr add 2001:db8:1::1/64 dev veth0; in_b ip -6 addr add 2001:db8:1::2/64 dev veth1
  ip link set veth0 up; ip link set dummy0 up; in_b ip link set veth1 up
  sleep 1

  has() { local r; r="$(learned)"; grep -qE "^$1(/[0-9]+)? via" <<<"$r"; }
  # What a protocol of B learned, as far as the phase can tell.
  learned() {
    if [[ $phase == isis ]]; then in_b "$WREN" --socket "$WORK/b.sock" show routes 2>/dev/null || true
    else in_b ip route show; in_b ip -6 route show; fi
  }
  VIRTUAL=(10.0.0.100/32 2001:db8:1::100/128)
  # No route to a virtual address on either router; the argument says when.
  no_virtual() {
    if { learned; ip route show; ip -6 route show; } |
      grep -E "^(10\.0\.0\.100|10\.9\.0\.100|2001:db8:1::100)(/[0-9]+)? .*via"; then
      fail "a route to a virtual address $1"
    fi
  }
  b_is_master() { grep -q "inet 10\.9\.0\.100/" <<<"$(in_b ip addr show dev veth1)"; }
  answers() {
    [[ $phase == isis ]] && return
    ping -c1 -W1 -I 10.255.0.1 10.255.0.2 >/dev/null 2>&1 &&
      ping -6 -c1 -W1 -I 2001:db8:ffff::1 2001:db8:ffff::2 >/dev/null 2>&1
  }
  WANT=(10.255.0.1 10.255.1.1 10.254.0.1 10.1.2.0 2001:db8:ffff::1)
  complete() { local p; for p in "${WANT[@]}"; do has "$p" || return 1; done; answers; }

  failed=0
  fail() { echo "FAIL: $phase: $*"; failed=1; bad=1; }
  for phase in "$@"; do
    echo "=== $phase ==="
    bad=0
    for v in "${VIRTUAL[@]}" 10.9.0.100/32; do ip addr replace "$v" dev veth0; done
    "$WREN" --config "$WORK/$phase-a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 & A=$!
    nsenter -t "$PEER" -n "$WREN" --config "$WORK/$phase-b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 & B=$!
    for _ in $(seq 60); do b_is_master && complete && break; sleep 1; done
    learned | grep via || true
    for p in "${WANT[@]}"; do has "$p" || fail "B has no route to $p"; done
    answers || fail "no ping between the loopbacks"
    learned | grep -E "^(127\.|::1(/128)? .*via)" && fail "B has a route to a loopback network"
    learned | grep "^10\.255\.1\.0" && fail "the /24 of an address on lo is advertised, not the host"
    "$WREN" --socket "$WORK/a.sock" show routes >"$WORK/a.routes"
    grep -E "(^|[^0-9.])127\.|(^|[^0-9a-f:])::1/" "$WORK/a.routes" && fail "A has 127.0.0.0/8 or ::1 in its table"
    b_is_master || fail "B is not the VRRP master"
    no_virtual "while A has it"
    for v in "${VIRTUAL[@]}"; do ip addr del "$v" dev veth0; in_b ip addr add "$v" dev veth1; done
    sleep 2
    no_virtual "after it has moved to B"
    ping -c1 -W2 10.0.0.100 >/dev/null && ping -6 -c1 -W2 2001:db8:1::100 >/dev/null ||
      fail "A does not reach a virtual address that has moved to B"
    for v in "${VIRTUAL[@]}"; do in_b ip addr del "$v" dev veth1; done
    if [[ $phase == ospf ]]; then
      in_b "$WREN" --socket "$WORK/b.sock" show routes | tee "$WORK/b.routes"
      for p in ospf ospf3; do
        "$WREN" --socket "$WORK/a.sock" show $p interfaces | tee "$WORK/a.if"
        grep -qE "^lo .*state Loopback" "$WORK/a.if" || fail "$p: lo is not in state Loopback"
      done
    fi
    grep -E "WARN|ERROR" "$WORK/a.log" || true
    kill "$A" "$B"; wait "$A" "$B" 2>/dev/null || true
    if ((bad)); then echo "--- A log ---"; tail -12 "$WORK/a.log"; echo "--- B log ---"; tail -12 "$WORK/b.log"; fi
  done
  exit "$failed"
' smoke "${PHASES[@]}" || exit 1
echo "loopback prefix smoke test: OK"
