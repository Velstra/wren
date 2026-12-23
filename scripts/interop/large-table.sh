#!/usr/bin/env bash
# Interop case: a large table in both directions at once. A session that carries many
# thousand routes must neither be reset nor lose one of them.
#
#   Wren  AS 65001  wren0 10.0.0.1/24 2001:db8::1/64
#   peer  AS 65002  peer0 10.0.0.2/24 2001:db8::2/64
#
#   1. converged: the peer announces LARGE_TABLE /24s of 20.0.0.0/8 and as many /48s of
#      2a00::/16, Wren (`network`) the same number of 30.0.0.0/8 and 2b00::/16, all of
#      it while the other direction is loading. Every route is in Wren's RIB and FIB and
#      in the peer's table, and each session was established once.
#   2. the peer withdraws its routes: all of them leave Wren's RIB and FIB, Wren's own
#      stay at the peer, no session reset.
#
# LARGE_TABLE is the number of routes per family and direction (default 10000; the
# time the kernel routes take grows with the square of it).
#
# Usage: bash scripts/interop/large-table.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main large-table "$@"
interop_require_peer
N="${LARGE_TABLE:-10000}"

# The first N prefixes behind <v4 first octet> and <v6 first group>, one per line, each
# between <before> and <after>.
prefixes4() {  # <octet> <before> <after>
  awk -v n="$N" -v o="$1" -v b="$2" -v a="$3" \
    'BEGIN { for (i = 0; i < n; i++) printf "%s%d.%d.%d.0/24%s\n", b, o, i / 256, i % 256, a }'
}
prefixes6() {  # <group> <before> <after>
  awk -v n="$N" -v g="$1" -v b="$2" -v a="$3" \
    'BEGIN { for (i = 0; i < n; i++) printf "%s%s:1:%x::/48%s\n", b, g, i + 1, a }'
}

{
  cat <<EOF
router-id = "10.0.0.1"
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 30
next-hop6           = "2001:db8::1"
ebgp-require-policy = false
network = [
EOF
  prefixes4 30 '"' '",'
  prefixes6 2b00 '"' '",'
  cat <<EOF
]
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
[[bgp.neighbor]]
address   = "2001:db8::2"
remote-as = 65002
EOF
} >"$CASE_DIR/wren.toml"

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip -6 addr add 2001:db8::1/64 dev "$WREN_IF" nodad
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip -6 addr add 2001:db8::2/64 dev "$PEER_IF" nodad

if [[ "$PEER" == frr ]]; then
  # The routes are kernel routes that FRR redistributes: 50,000 `network` statements
  # take vtysh minutes.
  { prefixes4 20 'route add blackhole ' ''; prefixes6 2a00 'route add blackhole ' ''; } \
    >"$CASE_DIR/peer-routes.batch"
  in_peer ip -batch "$CASE_DIR/peer-routes.batch"
  cat >"$CASE_DIR/frr/frr.conf" <<EOF
frr defaults traditional
hostname peer
router bgp 65002
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 timers bgp 10 30
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 timers connect 5
 neighbor 2001:db8::1 remote-as 65001
 neighbor 2001:db8::1 timers connect 5
 address-family ipv4 unicast
  redistribute kernel
  neighbor 10.0.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  redistribute kernel
  neighbor 2001:db8::1 activate
 exit-address-family
EOF
  frr_start bgpd
  # zebra is busy with the routes at first, and bgpd does not know the interfaces before
  # it is done. Until then it refuses routes with a link-local next hop, for good.
  frr_has_its_routes() {
    [[ "$(vtysh -c "show bgp ipv$1 unicast" | grep -cE "^ \\*> +$2")" == "$N" ]]
  }
  wait_until 60 "FRR's IPv4 routes" frr_has_its_routes 4 '20\.'
  wait_until 60 "FRR's IPv6 routes" frr_has_its_routes 6 2a00:
else
  {
    cat <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.0.0.2;
protocol device {}
protocol static table4 {
  ipv4;
EOF
    prefixes4 20 '  route ' ' unreachable;'
    printf '}\nprotocol static table6 {\n  ipv6;\n'
    prefixes6 2a00 '  route ' ' unreachable;'
    cat <<EOF
}
protocol bgp wren4 {
  local 10.0.0.2 as 65002;
  neighbor 10.0.0.1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv4 { import all; export where source = RTS_STATIC; };
}
protocol bgp wren6 {
  local 2001:db8::2 as 65002;
  neighbor 2001:db8::1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv6 { import all; export where source = RTS_STATIC; };
}
EOF
  } >"$CASE_DIR/bird.conf"
  bird_start
fi

is() { [[ "$("${@:2}")" == "$1" ]]; }  # <expected> <cmd...>
in_wren_rib() { wren_cli show bgp | grep -cE -- "$1.* via" || true; }
in_wren_fib() { ip -"$1" route show proto bgp | wc -l; }
in_peer_table() {  # <4|6> <the first part of Wren's prefixes>
  if [[ "$PEER" == frr ]]; then
    vtysh -c "show bgp ipv$1 unicast neighbors $([[ $1 == 4 ]] && echo 10.0.0.1 || echo 2001:db8::1) routes" \
      | grep -cE -- "(^|[ >])$2" || true
  else
    birdc show route protocol "wren$1" | grep -cE "^$2" || true
  fi
}
established_count() { grep -c "BGP session established" "$CASE_DIR/wren.log" || true; }

pcap_start
wren_start

# --- 1. converged ----------------------------------------------------------------
check_within 30 est "both sessions Established" is 2 established_count
require_within 120 rib4 "Wren RIB: $N IPv4 routes of the peer" is "$N" in_wren_rib '20\.[0-9.]+/24'
require_within 120 rib6 "Wren RIB: $N IPv6 routes of the peer" is "$N" in_wren_rib '2a00:[0-9a-f:]+/48'
require_within 120 fib4 "Wren FIB: $N IPv4 routes" is "$N" in_wren_fib 4
require_within 120 fib6 "Wren FIB: $N IPv6 routes" is "$N" in_wren_fib 6
require_within 60 peer4 "peer: $N IPv4 routes from Wren" is "$N" in_peer_table 4 '30\.'
require_within 60 peer6 "peer: $N IPv6 routes from Wren" is "$N" in_peer_table 6 2b00:
check noreset "each session was established once" is 2 established_count

# --- 2. the peer withdraws -------------------------------------------------------
if [[ "$PEER" == frr ]]; then
  frr_conf "router bgp 65002" "address-family ipv4 unicast" "no redistribute kernel" \
    "exit-address-family" "address-family ipv6 unicast" "no redistribute kernel" \
    >"$CASE_DIR/frr/withdraw.log"
else
  birdc disable '"table*"' >"$CASE_DIR/birdc-withdraw.log"
fi
require_within 60 w-rib4 "withdrawn: no IPv4 route left in Wren's RIB" is 0 in_wren_rib '20\.[0-9.]+/24'
require_within 60 w-rib6 "withdrawn: no IPv6 route left in Wren's RIB" is 0 in_wren_rib '2a00:[0-9a-f:]+/48'
require_within 120 w-fib4 "withdrawn: no IPv4 route left in Wren's FIB" is 0 in_wren_fib 4
require_within 120 w-fib6 "withdrawn: no IPv6 route left in Wren's FIB" is 0 in_wren_fib 6
check w-peer4 "withdrawn: Wren's IPv4 routes still at the peer" is "$N" in_peer_table 4 '30\.'
check w-peer6 "withdrawn: Wren's IPv6 routes still at the peer" is "$N" in_peer_table 6 2b00:
check w-noreset "withdrawn: no session was reset" is 2 established_count
interop_finish
