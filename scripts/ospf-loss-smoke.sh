#!/usr/bin/env bash
# The OSPFv2 and OSPFv3 database exchange on a bad link (RFC 2328 §10.6-§10.9, §13).
# Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. OSPF uses a raw IPPROTO_OSPF
# (89) socket, which needs CAP_NET_RAW — held by the netns-root inside
# `unshare -Urn`. The link is made bad with `tc netem`; without the sch_netem kernel
# module the test is skipped.
#
# Topology: A (router-id 10.0.0.1) <--OSPFv2 + OSPFv3 point-to-point--> B (10.0.0.2)
# over a veth. Both redistribute static routes, A 300 and B 600 per family, so every
# exchange takes many packets.
#
#   * loss   — each side loses 20 % of what it sends: v2 and v3 reach Full, both
#              routers hold the same OSPFv2 database, and each has every route of
#              the other in both families (there is no `show ospf3 database`);
#   * change — on a slow link (300 ms each way) the MTU of both ends is lowered from
#              9000 to 1500 in the middle of the exchange, once for each protocol:
#              the same result.
#
# Usage:  bash scripts/ospf-loss-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

if ! smoke_ns bash -c 'ip link add d0 type dummy && tc qdisc add dev d0 root netem loss 1%' 2>/dev/null; then
  echo "SKIP: this kernel has no netem qdisc (sch_netem)"
  exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
A_ROUTES=300 B_ROUTES=600

# config ROUTER-ID INTERFACE NET4 NET6 ROUTES
config() {
  cat <<EOC
router-id = "$1"
[ospf]
enabled = true
interfaces = ["$2"]
network-type = "point-to-point"
hello-interval = 1
dead-interval = 40
redistribute-static = true
[ospf3]
enabled = true
interfaces = ["$2"]
network-type = "point-to-point"
redistribute-static = true
EOC
  for ((i = 0; i < $5; i++)); do
    printf '[[static]]\nprefix = "%s.%d.%d.0/24"\nvia = "192.0.2.9"\n' "$3" $((100 + i / 256)) $((i % 256))
    printf '[[static]]\nprefix = "%s:%x::/48"\nvia = "2001:db8:ffff::9"\n' "$4" "$i"
  done
}
config 10.0.0.1 veth0 11 2001:a $A_ROUTES >"$WORK/a.toml"
config 10.0.0.2 veth1 12 2001:b $B_ROUTES >"$WORK/b.toml"

export WREN WORK A_ROUTES B_ROUTES
smoke_ns bash -c '
  set -e
  ip link set lo up
  unshare -n -- sleep infinity & BPID=$!
  until [[ "$(readlink /proc/$BPID/ns/net)" != "$(readlink /proc/self/ns/net)" ]]; do sleep 0.05; done
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $BPID
  in_b() { nsenter -t $BPID -n "$@"; }
  sysctl -qw net.ipv6.conf.veth0.accept_dad=0
  in_b sysctl -qw net.ipv6.conf.veth1.accept_dad=0
  ip addr add 10.0.0.1/24 dev veth0; ip link set veth0 up
  in_b ip addr add 10.0.0.2/24 dev veth1; in_b ip link set veth1 up; in_b ip link set lo up
  # Next hops for the static routes, off the OSPF link.
  for side in "" in_b; do
    $side ip link add stub0 type dummy; $side ip link set stub0 up
    $side ip addr add 192.0.2.1/24 dev stub0
    $side ip addr add 2001:db8:ffff::1/64 dev stub0 nodad
  done
  sleep 1
  ok=1
  fail() { echo "FAIL: $*"; ok=0; }

  show() { "$WREN" --socket "$WORK/$tag-$1.sock" show "$2" "$3" 2>&1 || true; }
  is_state() { show "$1" "$2" neighbors | grep -q "state $3\$"; }
  full() { is_state a ospf Full && is_state a ospf3 Full && is_state b ospf Full && is_state b ospf3 Full; }
  states() { echo "A v2: $(show a ospf neighbors) v3: $(show a ospf3 neighbors); B v2: $(show b ospf neighbors) v3: $(show b ospf3 neighbors)"; }
  # The prefix filter keeps the /64s of the stub link out of the count.
  all_routes() {
    A4=$(ip -4 route show proto ospf | grep -c "^12\.") || true
    A6=$(ip -6 route show proto ospf | grep -c "^2001:b:") || true
    B4=$(in_b ip -4 route show proto ospf | grep -c "^11\.") || true
    B6=$(in_b ip -6 route show proto ospf | grep -c "^2001:a:") || true
    [[ $A4 -eq $B_ROUTES && $A6 -eq $B_ROUTES && $B4 -eq $A_ROUTES && $B6 -eq $A_ROUTES ]]
  }
  database() { show "$1" ospf database | sed "s/ age [0-9]*//" | sort; }
  same_database() {
    database a >"$WORK/$tag-a.db"; database b >"$WORK/$tag-b.db"
    [[ $(wc -l <"$WORK/$tag-a.db") -gt $((A_ROUTES + B_ROUTES)) ]] && cmp -s "$WORK/$tag-a.db" "$WORK/$tag-b.db"
  }
  await() { # SECONDS COMMAND...
    local end=$((SECONDS + $1)); shift
    until "$@"; do
      ((SECONDS < end)) && kill -0 $A $B 2>/dev/null || return 1
      sleep 0.2
    done
  }
  start() { # TAG MTU NETEM...
    tag="$1"; ip link set veth0 mtu "$2"; in_b ip link set veth1 mtu "$2"; shift 2
    echo "=== $tag: $* ==="
    tc qdisc replace dev veth0 root netem limit 100000 "$@"
    in_b tc qdisc replace dev veth1 root netem limit 100000 "$@"
    # Not through in_b: `$!` has to be the daemon, not a subshell around it.
    nsenter -t $BPID -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/$tag-b.sock" >"$WORK/$tag-b.log" 2>&1 & B=$!
    "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/$tag-a.sock" >"$WORK/$tag-a.log" 2>&1 & A=$!
  }
  finish() {
    local began=$SECONDS
    await 240 full || fail "$tag: not Full on both ends: $(states)"
    echo "Full after $((SECONDS - began)) s"
    await 90 same_database || { fail "$tag: the OSPFv2 databases differ"; diff "$WORK/$tag-a.db" "$WORK/$tag-b.db" | head; }
    await 90 all_routes || fail "$tag: routes: A has $A4 v2 and $A6 v3 of $B_ROUTES, B has $B4 and $B6 of $A_ROUTES"
    full || fail "$tag: left Full again: $(states)"
    echo "$(wc -l <"$WORK/$tag-a.db") LSAs in both OSPFv2 databases after $((SECONDS - began)) s"
    tc -s qdisc show dev veth0 | sed -n "s/^ Sent/  A sent/p"
    kill $A $B 2>/dev/null || true; wait $A $B 2>/dev/null || true
    ip route flush proto ospf; ip -6 route flush proto ospf; ip route flush proto static; ip -6 route flush proto static
    in_b ip route flush proto ospf; in_b ip -6 route flush proto ospf; in_b ip route flush proto static; in_b ip -6 route flush proto static
  }

  start loss 1500 loss 20%
  finish

  for proto in ospf ospf3; do
    start "change-$proto" 9000 delay 300ms
    await 60 is_state b $proto Exchange || fail "$tag: never seen in Exchange: $(states)"
    ip link set veth0 mtu 1500; in_b ip link set veth1 mtu 1500
    is_state b $proto Exchange || fail "$tag: the exchange was over before the MTU was lowered"
    finish
    for side in a b; do
      grep -q "MTU changed" "$WORK/$tag-$side.log" || fail "$tag: $side did not log the MTU change"
    done
  done

  if [[ $ok -ne 1 ]]; then
    for f in "$WORK"/*.log; do echo "--- ${f##*/} (tail) ---"; tail -n 15 "$f" | cut -c1-300; done
  fi
  exit $((ok == 1 ? 0 : 1))
'
echo "ospf lossy link smoke test: OK"
