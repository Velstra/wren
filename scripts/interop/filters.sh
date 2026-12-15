#!/usr/bin/env bash
# Interop case: route policy at the edge — an import filter, an export filter, and
# RFC 8212 default-deny on a session with no policy at all.
#
#   Wren  AS 65001  wren0 10.0.0.1/24 2001:db8::1/64
#   peer  AS 65002  peer0 10.0.0.2/24 2001:db8::2/64   lo 10.22.1.1 10.66.6.1
#
# IPv4 session, with policy on Wren:
#   import "from-peer"  accepts only 10.22.1.0/24, rejects everything else
#   export "to-peer"    accepts only 10.11.1.0/24 of Wren's two networks
# The peer announces 10.22.1.0/24 (authorized) and 10.66.6.0/24 (not).
#
# IPv6 session, no policy on Wren and RFC 8212 left at its default (enforced): the
# peer announces 2001:db8:66::/48 and Wren must neither install it nor advertise
# anything back.
#
# Each rejection is checked against the peer's own view of what it sent, so a
# missing route is Wren's policy and not a peer that never announced it. The
# unauthorized prefix must stay out of Wren's RIB and FIB for the whole
# observation window, and a ping toward it must find no route, while a ping to the
# authorized prefix succeeds.
#
# Usage: bash scripts/interop/filters.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main filters "$@"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"

[[filter]]
name    = "from-peer"
default = "reject"
[[filter.rule]]
prefix = ["10.22.1.0/24"]
action = "accept"

[[filter]]
name    = "to-peer"
default = "reject"
[[filter.rule]]
prefix = ["10.11.1.0/24"]
action = "accept"

[bgp]
enabled   = true
local-as  = 65001
hold-time = 30
network   = ["10.11.1.0/24", "10.11.2.0/24", "2001:db8:11::/64"]
next-hop6 = "2001:db8::1"
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
import    = "from-peer"
export    = "to-peer"
[[bgp.neighbor]]
address   = "2001:db8::2"
remote-as = 65002
EOF

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip -6 addr add 2001:db8::1/64 dev "$WREN_IF" nodad
ip addr add 10.11.1.1/32 dev lo
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip -6 addr add 2001:db8::2/64 dev "$PEER_IF" nodad
in_peer ip addr add 10.22.1.1/32 dev lo
in_peer ip addr add 10.66.6.1/32 dev lo
in_peer ip -6 addr add 2001:db8:66::1/128 dev lo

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
  network 10.22.1.0/24
  network 10.66.6.0/24
  neighbor 10.0.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:66::/48
  neighbor 2001:db8::1 activate
 exit-address-family
EOF
  frr_start bgpd
else
  cat >"$CASE_DIR/bird.conf" <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.0.0.2;
protocol device {}
protocol static { ipv4; route 10.22.1.0/24 unreachable; route 10.66.6.0/24 unreachable; }
protocol static { ipv6; route 2001:db8:66::/48 unreachable; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol kernel { ipv6 { export where source = RTS_BGP; }; }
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
  bird_start
fi

pcap_start
wren_start

check_within 30 est4 "Wren: IPv4 session Established" \
  out_has '10\.0\.0\.2 AS 65002 Established' wren_cli show bgp neighbors
check_within 15 est6 "Wren: IPv6 session Established (RFC 8212 does not reset it)" \
  out_has '2001:db8::2 AS 65002 Established' wren_cli show bgp neighbors

# The peer really sent all three, so anything missing on Wren is Wren's doing.
if [[ "$PEER" == frr ]]; then
  check_within 10 peer-sent-v4 "FRR advertised 10.22.1.0/24 and 10.66.6.0/24 to Wren" \
    out_has '10\.66\.6\.0/24' vtysh -c "show bgp ipv4 unicast neighbors 10.0.0.1 advertised-routes"
  check_within 10 peer-sent-v6 "FRR advertised 2001:db8:66::/48 to Wren" \
    out_has '2001:db8:66::/48' vtysh -c "show bgp ipv6 unicast neighbors 2001:db8::1 advertised-routes"
else
  check_within 10 peer-sent-v4 "BIRD exports 10.66.6.0/24 to Wren" \
    out_has '10\.66\.6\.0/24' birdc show route export wren4
  check_within 10 peer-sent-v6 "BIRD exports 2001:db8:66::/48 to Wren" \
    out_has '2001:db8:66::/48' birdc show route export wren6
fi

check_within 15 import-ok "import: authorized 10.22.1.0/24 installed (RIB)" \
  out_has '10\.22\.1\.0/24 via 10\.0\.0\.2' wren_cli show bgp
check_within 10 import-ok-fib "import: authorized 10.22.1.0/24 in the FIB" \
  out_has "10\.22\.1\.0/24 via 10\.0\.0\.2 dev $WREN_IF proto bgp" ip -4 route show 10.22.1.0/24
check_never 5 import-deny-rib "import: unauthorized 10.66.6.0/24 never in Wren's RIB" \
  out_has '10\.66\.6\.0/24' wren_cli show bgp
check_never 1 import-deny-fib "import: unauthorized 10.66.6.0/24 never in the FIB" \
  wren_fib_has 4 10.66.6.0/24
check never-v6-rib "RFC 8212: 2001:db8:66::/48 (no import policy) not in Wren's RIB" \
  bash -c '! "$0" --socket "$1" show bgp | grep -q "2001:db8:66::/48"' "$WREN" "$WREN_SOCK"
check never-v6-fib "RFC 8212: 2001:db8:66::/48 not in the FIB" \
  bash -c '! ip -6 route show 2001:db8:66::/48 | grep -q .'

if [[ "$PEER" == frr ]]; then
  check_within 10 export-ok "export: FRR learned 10.11.1.0/24" \
    out_has '10\.11\.1\.0/24' vtysh -c "show bgp ipv4 unicast 10.11.1.0/24"
  check_never 3 export-deny "export: FRR never learned 10.11.2.0/24" \
    out_has '10\.11\.2\.0/24' vtysh -c "show bgp ipv4 unicast"
  check rfc8212-export "RFC 8212: FRR received nothing on the policy-less IPv6 session" \
    out_has '"pfxRcd":0' vtysh -c "show bgp ipv6 unicast summary json"
else
  check_within 10 export-ok "export: BIRD learned 10.11.1.0/24" \
    out_has '10\.11\.1\.0/24 .*\[wren4 ' birdc show route 10.11.1.0/24
  check_never 3 export-deny "export: BIRD never learned 10.11.2.0/24" \
    out_has '10\.11\.2\.0/24' birdc show route protocol wren4
  check rfc8212-export "RFC 8212: BIRD imported nothing on the policy-less IPv6 session" \
    out_has '0 imported' birdc show protocols all wren6
fi

check_within 10 fwd-ok "forwarding: ping 10.11.1.1 -> 10.22.1.1 (authorized)" \
  ping_from 10.11.1.1 10.22.1.1
check fwd-deny "forwarding: no route from Wren to 10.66.6.1 (unauthorized)" \
  bash -c '! ping -c 1 -W 1 -I 10.11.1.1 10.66.6.1 >/dev/null 2>&1'

snapshot converged
interop_finish
