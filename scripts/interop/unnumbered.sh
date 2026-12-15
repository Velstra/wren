#!/usr/bin/env bash
# Interop case: IPv6 unnumbered — one eBGP session between link-local addresses
# only, carrying IPv4 unicast with an IPv6 next hop (RFC 8950, formerly RFC 5549,
# extended next hop) and IPv6 unicast with a link-local next hop (RFC 2545).
#
#   Wren  AS 65001  wren0 fe80::1 only   lo 10.11.0.1 2001:db8:11::1
#   peer  AS 65002  peer0 fe80::2 only   lo 10.22.0.1 2001:db8:22::1
#
# The link has no IPv4 address and no global IPv6 address at all. Wren dials
# fe80::2%wren0 with `next-hop6` set to its own link-local, so its 32-octet next hop
# is fe80::1 twice — the same encoding FRR uses on an unnumbered link. (A loopback
# global as `next-hop6` is not enough: BIRD rejects it as "not directly reachable"
# on a direct eBGP session, and RFC 2545 agrees the global must be on the link.)
#
# Checked on Wren: the session is Established, extended next hop was negotiated,
# the peer's IPv4 loopback is in the FIB as `via inet6 fe80::2 dev wren0` and its
# IPv6 loopback via fe80::2. Checked on the peer: Wren's routes installed via
# fe80::1. And a ping from Wren's loopback reaches the peer's in both families.
#
# Usage: bash scripts/interop/unnumbered.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main unnumbered "$@"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.11.0.1"
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 30
network             = ["10.11.0.1/32", "2001:db8:11::1/128"]
next-hop6           = "fe80::1"
ebgp-require-policy = false
[[bgp.neighbor]]
address          = "fe80::2%$WREN_IF"
remote-as        = 65002
extended-nexthop = true
EOF

interop_topology
interop_linklocal fe80::1 fe80::2
ip addr add 10.11.0.1/32 dev lo
ip -6 addr add 2001:db8:11::1/128 dev lo
in_peer ip addr add 10.22.0.1/32 dev lo
in_peer ip -6 addr add 2001:db8:22::1/128 dev lo

if [[ "$PEER" == frr ]]; then
  cat >"$CASE_DIR/frr/frr.conf" <<EOF
frr defaults traditional
hostname peer
router bgp 65002
 bgp router-id 10.22.0.1
 no bgp ebgp-requires-policy
 timers bgp 10 30
 neighbor fe80::1 remote-as 65001
 neighbor fe80::1 interface $PEER_IF
 neighbor fe80::1 capability extended-nexthop
 neighbor fe80::1 timers connect 5
 address-family ipv4 unicast
  network 10.22.0.1/32
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:22::1/128
  neighbor fe80::1 activate
 exit-address-family
EOF
  frr_start bgpd
else
  cat >"$CASE_DIR/bird.conf" <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.22.0.1;
protocol device {}
protocol direct { ipv4; ipv6; interface "lo"; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol kernel { ipv6 { export where source = RTS_BGP; }; }
protocol bgp wren {
  local as 65002;
  neighbor fe80::1 % '$PEER_IF' as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv4 { import all; export where source = RTS_DEVICE; extended next hop on; };
  ipv6 { import all; export where source = RTS_DEVICE; };
}
EOF
  bird_start
fi

pcap_start
wren_start

check_within 30 est "Wren: link-local session to fe80::2 Established" \
  out_has 'fe80::2 AS 65002 Established' wren_cli show bgp neighbors
check_within 15 rib4 "Wren RIB: 10.22.0.1/32 via an IPv6 next hop" \
  out_has '10\.22\.0\.1/32 via fe80::2' wren_cli show bgp
check_within 15 rib6 "Wren RIB: 2001:db8:22::1/128 via fe80::2" \
  out_has '2001:db8:22::1/128 via fe80::2' wren_cli show bgp
check_within 10 fib4 "Wren FIB: 10.22.0.1 via inet6 fe80::2 dev $WREN_IF proto bgp" \
  out_has "10\.22\.0\.1 via inet6 fe80::2 dev $WREN_IF proto bgp" ip -4 route show 10.22.0.1
check_within 10 fib6 "Wren FIB: 2001:db8:22::1 via fe80::2 dev $WREN_IF proto bgp" \
  out_has "2001:db8:22::1 via fe80::2 dev $WREN_IF proto bgp" ip -6 route show 2001:db8:22::1

if [[ "$PEER" == frr ]]; then
  check_within 10 peer-enh "FRR: extended next hop negotiated with Wren" \
    out_has 'Extended nexthop: advertised and received' vtysh -c "show bgp neighbors fe80::1"
  check_within 10 peer-rib4 "FRR: 10.11.0.1/32 learned via fe80::1" \
    out_has 'fe80::1' vtysh -c "show bgp ipv4 unicast 10.11.0.1/32"
  check_within 10 peer-rib6 "FRR: 2001:db8:11::1/128 learned" \
    out_has '2001:db8:11::1/128' vtysh -c "show bgp ipv6 unicast 2001:db8:11::1/128"
else
  check_within 10 peer-rib4 "BIRD: 10.11.0.1/32 learned via fe80::1" \
    out_has 'via fe80::1' birdc show route 10.11.0.1/32 all
  check_within 10 peer-rib6 "BIRD: 2001:db8:11::1/128 learned" \
    out_has '2001:db8:11::1/128 .*\[wren ' birdc show route 2001:db8:11::1/128
fi
check_within 10 peer-fib4 "peer FIB: 10.11.0.1 via inet6 fe80::1" \
  out_has 'via inet6 fe80::1' in_peer ip -4 route show 10.11.0.1

check_within 10 fwd4 "forwarding: ping 10.11.0.1 -> 10.22.0.1 over the unnumbered link" \
  ping_from 10.11.0.1 10.22.0.1
check_within 10 fwd6 "forwarding: ping 2001:db8:11::1 -> 2001:db8:22::1" \
  ping_from 2001:db8:11::1 2001:db8:22::1

sleep 5
check stable "session still Established after 5 s" \
  out_has 'fe80::2 AS 65002 Established' wren_cli show bgp neighbors

snapshot converged
interop_finish
