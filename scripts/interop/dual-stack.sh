#!/usr/bin/env bash
# Interop case: dual-stack eBGP — one IPv4 session carrying IPv4 unicast and one
# IPv6 session carrying IPv6 unicast (the usual FRR/BIRD layout), against an
# independent peer.
#
#   Wren  AS 65001  wren0 10.0.0.1/24 2001:db8::1/64   lo 10.11.0.1 2001:db8:11::1
#   peer  AS 65002  peer0 10.0.0.2/24 2001:db8::2/64   lo 10.22.0.1 2001:db8:22::1
#
# Each side announces its loopbacks. Checked on Wren: both sessions Established,
# the peer's loopbacks in the BGP RIB and in the kernel FIB of Wren's namespace
# (proto bgp, via the peer), and a ping from Wren's loopback to the peer's in each
# family — which only returns if the peer installed Wren's loopback too. Checked on
# the peer: it received exactly Wren's two prefixes, each in its own family, and —
# from the capture — Wren sent no IPv4 unicast at all (no NEXT_HOP, no base NLRI or
# withdrawals, no IPv4 End-of-RIB) on the IPv6 session, which negotiated IPv6 only.
# Each session is established once and never reset.
#
# Usage: bash scripts/interop/dual-stack.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main dual-stack "$@"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 30
network             = ["10.11.0.1/32", "2001:db8:11::1/128"]
next-hop6           = "2001:db8::1"
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
[[bgp.neighbor]]
address   = "2001:db8::2"
remote-as = 65002
EOF

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip -6 addr add 2001:db8::1/64 dev "$WREN_IF" nodad
ip addr add 10.11.0.1/32 dev lo
ip -6 addr add 2001:db8:11::1/128 dev lo
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip -6 addr add 2001:db8::2/64 dev "$PEER_IF" nodad
in_peer ip addr add 10.22.0.1/32 dev lo
in_peer ip -6 addr add 2001:db8:22::1/128 dev lo

if [[ "$PEER" == frr ]]; then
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
  network 10.22.0.1/32
  neighbor 10.0.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:22::1/128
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
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol kernel { ipv6 { export where source = RTS_BGP; }; }
protocol bgp wren4 {
  local 10.0.0.2 as 65002;
  neighbor 10.0.0.1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv4 { import all; export where source = RTS_DEVICE; };
}
protocol bgp wren6 {
  local 2001:db8::2 as 65002;
  neighbor 2001:db8::1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv6 { import all; export where source = RTS_DEVICE; };
}
EOF
  bird_start
fi

pcap_start
wren_start

check_within 30 est4 "Wren: IPv4 session Established" \
  out_has '10\.0\.0\.2 AS 65002 Established' wren_cli show bgp neighbors
check_within 15 est6 "Wren: IPv6 session Established" \
  out_has '2001:db8::2 AS 65002 Established' wren_cli show bgp neighbors
check_within 15 rib4 "Wren RIB: 10.22.0.1/32 via 10.0.0.2" \
  out_has '10\.22\.0\.1/32 via 10\.0\.0\.2' wren_cli show bgp
check_within 15 rib6 "Wren RIB: 2001:db8:22::1/128 learned" \
  out_has '2001:db8:22::1/128 via (fe80:|2001:db8::2)' wren_cli show bgp
check_within 10 fib4 "Wren FIB: 10.22.0.1 proto bgp via 10.0.0.2 dev $WREN_IF" \
  out_has "10\.22\.0\.1 via 10\.0\.0\.2 dev $WREN_IF proto bgp" ip -4 route show 10.22.0.1
check_within 10 fib6 "Wren FIB: 2001:db8:22::1 proto bgp dev $WREN_IF" \
  out_has "2001:db8:22::1 via [0-9a-f:]+ dev $WREN_IF proto bgp" ip -6 route show 2001:db8:22::1

if [[ "$PEER" == frr ]]; then
  check_within 10 peer-rib4 "FRR learned 10.11.0.1/32 from Wren" \
    out_has '10\.11\.0\.1/32' vtysh -c "show bgp ipv4 unicast 10.11.0.1/32"
  check_within 10 peer-rib6 "FRR learned 2001:db8:11::1/128 from Wren" \
    out_has '2001:db8:11::1/128' vtysh -c "show bgp ipv6 unicast 2001:db8:11::1/128"
  # The IPv4 session carries no IPv6 routes and vice versa: what each received
  # must be exactly one prefix of its own family.
  check frr-pfx-v4 "FRR: the IPv4 session received exactly 1 IPv4 prefix" \
    out_has '"pfxRcd":1' vtysh -c "show bgp ipv4 unicast summary json"
  check frr-pfx-v6 "FRR: the IPv6 session received exactly 1 IPv6 prefix" \
    out_has '"pfxRcd":1' vtysh -c "show bgp ipv6 unicast summary json"
else
  check_within 10 peer-rib4 "BIRD learned 10.11.0.1/32 from Wren" \
    out_has '10\.11\.0\.1/32 .*\[wren4 ' birdc show route 10.11.0.1/32
  check_within 10 peer-rib6 "BIRD learned 2001:db8:11::1/128 from Wren" \
    out_has '2001:db8:11::1/128 .*\[wren6 ' birdc show route 2001:db8:11::1/128
fi

check_within 10 fwd4 "forwarding: ping 10.11.0.1 -> 10.22.0.1" ping_from 10.11.0.1 10.22.0.1
check_within 10 fwd6 "forwarding: ping 2001:db8:11::1 -> 2001:db8:22::1" \
  ping_from 2001:db8:11::1 2001:db8:22::1

# Stability: nothing negotiated badly enough to be torn down a moment later.
sleep 5
check stable4 "IPv4 session still Established after 5 s" \
  out_has '10\.0\.0\.2 AS 65002 Established' wren_cli show bgp neighbors
check stable6 "IPv6 session still Established after 5 s" \
  out_has '2001:db8::2 AS 65002 Established' wren_cli show bgp neighbors
check no-notification "Wren log: no NOTIFICATION sent or received" \
  bash -c '! grep -qi "notification" "$0"' "$CASE_DIR/wren.log"
check no-flap "Wren log: each session established exactly once" \
  bash -c '[[ "$(grep -c "BGP session established" "$0")" == 2 ]]' "$CASE_DIR/wren.log"

# Address-family negotiation: the IPv6 session carries IPv6 unicast only, so Wren
# must not put IPv4 unicast on it (RFC 4760 §8).
v6_session_updates() {
  "$WREN_INTEROP_TCPDUMP" -r "$CASE_DIR/capture.pcap" -nvv \
    'ip6 and src host 2001:db8::1 and dst host 2001:db8::2 and tcp port 179' 2>/dev/null
}
no_ipv4_on_v6_session() {
  local o
  o="$(v6_session_updates)"
  # The session did carry UPDATEs (the IPv6 route and its End-of-RIB) ...
  grep -q 'Update Message' <<<"$o" || return 1
  # ... but no IPv4 NEXT_HOP, base NLRI or withdrawals, and no 23-octet UPDATE (the
  # IPv4 End-of-RIB).
  ! grep -Eq 'Next Hop \(3\)|Updated routes:|Withdrawn routes:|Update Message \(2\), length: 23$' <<<"$o"
}
if [[ -s "$CASE_DIR/capture.pcap" ]]; then
  check afi-v6-only "capture: no IPv4 unicast from Wren on the IPv6-only session" no_ipv4_on_v6_session
else
  echo "afi-v6-only not checked: no capture ($(cat "$CASE_DIR/capture.skipped" 2>/dev/null))"
fi
if [[ "$PEER" == frr ]]; then
  check frr-afi "FRR log: no UPDATE for a non-negotiated address family" \
    bash -c '! grep -q "non-enabled AFI/SAFI" "$0"' "$CASE_DIR/frr/bgpd.log"
fi

snapshot converged
interop_finish
