#!/usr/bin/env bash
# Interop case: withdrawals in both directions and both families, over sessions
# that stay up — the route must leave Wren's RIB *and* the kernel FIB in Wren's
# namespace, and stop forwarding, while everything else keeps working.
#
#   Wren  AS 65001  wren0 10.0.0.1/24 2001:db8::1/64   lo 10.11.0.1 2001:db8:11::1
#   peer  AS 65002  peer0 10.0.0.2/24 2001:db8::2/64   lo 10.22.0.1 10.22.5.1
#                                                         2001:db8:22::1 2001:db8:22:5::1
#
#   1. converged: the peer announces its loopbacks plus 10.22.5.0/24 and
#      2001:db8:22:5::/64; Wren announces its loopbacks (`network`) plus
#      10.11.5.0/24 and 2001:db8:11:5::/64 (blackhole statics, redistributed). All
#      in RIB and FIB, pings across.
#   2. peer withdraws 10.22.5.0/24 and 2001:db8:22:5::/64 (FRR `no network`, BIRD
#      disables the static protocol holding them): gone from Wren's RIB and FIB,
#      10.22.5.1 unreachable, the loopback routes untouched, no session reset.
#   3. peer re-announces them: back in RIB and FIB, reachable again.
#   4. Wren withdraws 10.11.5.0/24 and 2001:db8:11:5::/64 by dropping the statics
#      and reloading its configuration: gone from the peer's table and kernel,
#      Wren's loopbacks still there, no session reset. (Statics because a reload
#      applies static-route changes live; a changed `[bgp] network` list is not.)
#
# Usage: bash scripts/interop/withdraw.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main withdraw "$@"
interop_require_peer

wren_conf() {  # [blackhole static prefixes...]
  local statics="" n
  for n in "$@"; do statics+=$'[[static]]\n'"prefix = \"$n\""$'\nblackhole = true\n'; done
  cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"
${statics}[bgp]
enabled             = true
local-as            = 65001
hold-time           = 30
network             = ["10.11.0.1/32", "2001:db8:11::1/128"]
redistribute        = ["static"]
next-hop6           = "2001:db8::1"
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
[[bgp.neighbor]]
address   = "2001:db8::2"
remote-as = 65002
EOF
}
wren_conf 10.11.5.0/24 2001:db8:11:5::/64

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip -6 addr add 2001:db8::1/64 dev "$WREN_IF" nodad
ip addr add 10.11.0.1/32 dev lo
ip -6 addr add 2001:db8:11::1/128 dev lo
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip -6 addr add 2001:db8::2/64 dev "$PEER_IF" nodad
in_peer ip addr add 10.22.0.1/32 dev lo
in_peer ip addr add 10.22.5.1/32 dev lo
in_peer ip -6 addr add 2001:db8:22::1/128 dev lo
in_peer ip -6 addr add 2001:db8:22:5::1/128 dev lo

if [[ "$PEER" == frr ]]; then
  cat >"$CASE_DIR/frr/frr.conf" <<EOF
frr defaults traditional
hostname peer
router bgp 65002
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 no bgp default ipv4-unicast
 timers bgp 10 30
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 timers connect 5
 neighbor 2001:db8::1 remote-as 65001
 neighbor 2001:db8::1 timers connect 5
 address-family ipv4 unicast
  network 10.22.0.1/32
  network 10.22.5.0/24
  neighbor 10.0.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:22::1/128
  network 2001:db8:22:5::/64
  neighbor 2001:db8::1 activate
 exit-address-family
EOF
  frr_start bgpd
else
  cat >"$CASE_DIR/bird.conf" <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.0.0.2;
protocol device {}
protocol direct { ipv4; ipv6; interface "lo"; }
protocol static extra4 { ipv4; route 10.22.5.0/24 unreachable; }
protocol static extra6 { ipv6; route 2001:db8:22:5::/64 unreachable; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol kernel { ipv6 { export where source = RTS_BGP; }; }
protocol bgp wren4 {
  local 10.0.0.2 as 65002;
  neighbor 10.0.0.1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv4 { import all; export where source = RTS_STATIC || (source = RTS_DEVICE && net = 10.22.0.1/32); };
}
protocol bgp wren6 {
  local 2001:db8::2 as 65002;
  neighbor 2001:db8::1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv6 { import all; export where source = RTS_STATIC || (source = RTS_DEVICE && net = 2001:db8:22::1/128); };
}
EOF
  bird_start
fi

in_wren_rib() { wren_cli show bgp | grep -q -- "$1 via"; }
not_in_wren_rib() { ! in_wren_rib "$1"; }
not_in_fib() { ! ip -"$1" route show "$2" | grep -q .; }
in_fib() { ip -"$1" route show "$2" | grep -q "proto bgp"; }
in_peer_rib() {
  if [[ "$PEER" == frr ]]; then
    vtysh -c "show bgp $1 unicast $2" | grep -q "$2"
  else
    birdc show route "$2" | grep -q "$2"
  fi
}
not_in_peer_rib() { ! in_peer_rib "$@"; }
both_established() {
  local o
  o="$(wren_cli show bgp neighbors)"
  grep -q '10.0.0.2 AS 65002 Established' <<<"$o" && grep -q '2001:db8::2 AS 65002 Established' <<<"$o"
}
# Session uptime is not shown by `show bgp neighbors`; a reset is visible as the
# daemon logging a fresh establishment, so count those.
established_count() { grep -c "BGP session established" "$CASE_DIR/wren.log" || true; }

pcap_start
wren_start

# --- 1. converged ----------------------------------------------------------------
check_within 30 est "both sessions Established" both_established
check_within 15 c-rib4 "Wren RIB: 10.22.5.0/24" in_wren_rib 10.22.5.0/24
check_within 10 c-rib6 "Wren RIB: 2001:db8:22:5::/64" in_wren_rib 2001:db8:22:5::/64
check_within 10 c-fib4 "Wren FIB: 10.22.5.0/24 proto bgp" in_fib 4 10.22.5.0/24
check_within 10 c-fib6 "Wren FIB: 2001:db8:22:5::/64 proto bgp" in_fib 6 2001:db8:22:5::/64
check_within 10 c-fwd4 "ping 10.11.0.1 -> 10.22.5.1" ping_from 10.11.0.1 10.22.5.1
check_within 10 c-fwd6 "ping 2001:db8:11::1 -> 2001:db8:22:5::1" ping_from 2001:db8:11::1 2001:db8:22:5::1
check_within 10 c-peer4 "peer RIB: 10.11.5.0/24 from Wren" in_peer_rib ipv4 10.11.5.0/24
check_within 10 c-peer6 "peer RIB: 2001:db8:11:5::/64 from Wren" in_peer_rib ipv6 2001:db8:11:5::/64
snapshot 1-converged
est_before=$(established_count)

# --- 2. the peer withdraws ---------------------------------------------------------
if [[ "$PEER" == frr ]]; then
  frr_conf "router bgp 65002" "address-family ipv4 unicast" "no network 10.22.5.0/24" \
    "exit-address-family" "address-family ipv6 unicast" "no network 2001:db8:22:5::/64" \
    >"$CASE_DIR/frr/withdraw.log"
else
  birdc disable extra4 >"$CASE_DIR/birdc-withdraw.log"
  birdc disable extra6 >>"$CASE_DIR/birdc-withdraw.log"
fi
check_within 10 w-rib4 "withdrawn: 10.22.5.0/24 gone from Wren's RIB" not_in_wren_rib 10.22.5.0/24
check_within 10 w-rib6 "withdrawn: 2001:db8:22:5::/64 gone from Wren's RIB" not_in_wren_rib 2001:db8:22:5::/64
check_within 5 w-fib4 "withdrawn: 10.22.5.0/24 gone from Wren's FIB" not_in_fib 4 10.22.5.0/24
check_within 5 w-fib6 "withdrawn: 2001:db8:22:5::/64 gone from Wren's FIB" not_in_fib 6 2001:db8:22:5::/64
check w-fwd4 "withdrawn: 10.22.5.1 no longer reachable" \
  bash -c '! ping -c 1 -W 1 -I 10.11.0.1 10.22.5.1 >/dev/null 2>&1'
check w-fwd6 "withdrawn: 2001:db8:22:5::1 no longer reachable" \
  bash -c '! ping -6 -c 1 -W 1 -I 2001:db8:11::1 2001:db8:22:5::1 >/dev/null 2>&1'
check w-keep4 "withdrawn: 10.22.0.1/32 untouched and reachable" ping_from 10.11.0.1 10.22.0.1
check w-keep6 "withdrawn: 2001:db8:22::1/128 untouched and reachable" ping_from 2001:db8:11::1 2001:db8:22::1
check w-noflap "withdrawn: neither session was reset" \
  bash -c 'both="$1"; [[ "$(grep -c "BGP session established" "$0")" == "$both" ]]' "$CASE_DIR/wren.log" "$est_before"
snapshot 2-peer-withdrew

# --- 3. the peer re-announces ------------------------------------------------------
if [[ "$PEER" == frr ]]; then
  frr_conf "router bgp 65002" "address-family ipv4 unicast" "network 10.22.5.0/24" \
    "exit-address-family" "address-family ipv6 unicast" "network 2001:db8:22:5::/64" \
    >"$CASE_DIR/frr/reannounce.log"
else
  birdc enable extra4 >"$CASE_DIR/birdc-reannounce.log"
  birdc enable extra6 >>"$CASE_DIR/birdc-reannounce.log"
fi
check_within 10 r-fib4 "re-announced: 10.22.5.0/24 back in Wren's FIB" in_fib 4 10.22.5.0/24
check_within 10 r-fib6 "re-announced: 2001:db8:22:5::/64 back in Wren's FIB" in_fib 6 2001:db8:22:5::/64
check_within 10 r-fwd4 "re-announced: ping 10.22.5.1" ping_from 10.11.0.1 10.22.5.1
check_within 10 r-fwd6 "re-announced: ping 2001:db8:22:5::1" ping_from 2001:db8:11::1 2001:db8:22:5::1
snapshot 3-peer-reannounced

# --- 4. Wren withdraws --------------------------------------------------------------
est_before=$(established_count)
wren_conf
wren_cli reload >"$CASE_DIR/wren-reload.txt"
check_within 10 ww-peer4 "Wren withdrew: 10.11.5.0/24 gone from the peer" not_in_peer_rib ipv4 10.11.5.0/24
check_within 10 ww-peer6 "Wren withdrew: 2001:db8:11:5::/64 gone from the peer" not_in_peer_rib ipv6 2001:db8:11:5::/64
check ww-keep4 "Wren withdrew: 10.11.0.1/32 still at the peer" in_peer_rib ipv4 10.11.0.1/32
check ww-keep6 "Wren withdrew: 2001:db8:11::1/128 still at the peer" in_peer_rib ipv6 2001:db8:11::1/128
check ww-peer-fib4 "Wren withdrew: 10.11.5.0/24 gone from the peer's kernel" \
  bash -c '! nsenter -t "$0" -n ip -4 route show 10.11.5.0/24 | grep -q .' "$PEER_PID"
check ww-peer-fib6 "Wren withdrew: 2001:db8:11:5::/64 gone from the peer's kernel" \
  bash -c '! nsenter -t "$0" -n ip -6 route show 2001:db8:11:5::/64 | grep -q .' "$PEER_PID"
check ww-fwd "Wren withdrew: the loopbacks still forward" \
  bash -c 'ping -c 1 -W 2 -I 10.11.0.1 10.22.0.1 >/dev/null && ping -6 -c 1 -W 2 -I 2001:db8:11::1 2001:db8:22::1 >/dev/null'
check ww-noflap "Wren withdrew: neither session was reset" \
  bash -c 'both="$1"; [[ "$(grep -c "BGP session established" "$0")" == "$both" ]]' "$CASE_DIR/wren.log" "$est_before"
snapshot 4-wren-withdrew
interop_finish
