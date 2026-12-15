#!/usr/bin/env bash
# Interop case: BGP EVPN route types 2, 3 and 5 (RFC 7432, RFC 8365 VXLAN, RFC 9136)
# between Wren and FRR acting as a VTEP control plane.
#
#   Wren  AS 65010  10.0.0.1  VTEP 10.0.0.1   EVI 100 / VNI 10100,  IP-VRF tenant-a / L3 VNI 50100
#   FRR   AS 65010  10.0.0.2  VTEP 10.0.0.2   the same VNIs, backed by real Linux devices
#
# One iBGP session with only the L2VPN/EVPN family. Both ends use the automatic
# Route Targets (AS:VNI), so the test also proves the two derive them the same way.
#
# FRR's side is the stock Linux EVPN setup: a VXLAN device per VNI enslaved to a
# bridge, the L2 bridge's SVI and the L3 VNI's bridge in a VRF. A static FDB entry
# and a permanent neighbour on the SVI make zebra originate a type-2 MAC/IP route;
# `advertise-all-vni` originates the type-3 IMET route; `advertise ipv4 unicast` in
# the VRF originates a type-5 IP prefix route with the L3 VNI's router MAC.
#
# Checked on Wren (`show bgp evpn`, `show evpn`, `monitor evpn`): FRR's type-2 MAC
# and MAC/IP, its type-3 VTEP in the flood list, its type-5 prefix in the IP-VRF
# with FRR's router MAC. Checked on FRR: Wren's three route types in `show bgp
# l2vpn evpn`, and — the data plane FRR builds from them — Wren's MAC as a remote
# FDB entry on vxlan100 pointing at 10.0.0.1, Wren as a flood (00:00:00:00:00:00)
# destination, and Wren's tenant prefix as a route in the tenant-a VRF table.
#
# Not covered, and not to be inferred: route types 1 and 4 (Ethernet A-D, Ethernet
# Segment — multihoming), and VXLAN forwarding on Wren's side (Wren feeds a fabric
# data plane through `monitor evpn`; it does not program VXLAN devices itself).
#
# Usage: bash scripts/interop/evpn.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main evpn "$@"
if [[ "$PEER" == bird ]]; then
  interop_na "EVPN is exercised against FRR only; BIRD's EVPN support is not part of this matrix"
fi
interop_require_peer

WREN_MAC=02:00:5e:00:01:01
FRR_MAC=02:00:5e:00:02:01
WREN_RMAC=02:00:5e:00:00:aa

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"
[bgp]
enabled   = true
local-as  = 65010
hold-time = 30
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65010
evpn      = true
[bgp.evpn]
vtep-ip = "10.0.0.1"
[[bgp.evpn.instance]]
evi = 100
vni = 10100
advertise-mac = ["$WREN_MAC/10.100.0.11"]
[[bgp.evpn.ip-vrf]]
name = "tenant-a"
l3-vni = 50100
advertise-prefix = ["10.31.0.0/24"]
router-mac = "$WREN_RMAC"
EOF

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"

# FRR's VTEP: the devices zebra reads its VNIs from.
in_peer ip link add tenant-a type vrf table 1001
in_peer ip link set tenant-a up
in_peer ip link add br100 type bridge
in_peer ip link set br100 master tenant-a addrgenmode none
in_peer ip link set br100 address 02:00:5e:00:02:fe
in_peer ip addr add 10.100.0.2/24 dev br100
in_peer ip link add vxlan100 type vxlan id 10100 local 10.0.0.2 dstport 4789 nolearning
in_peer ip link set vxlan100 master br100 addrgenmode none
in_peer ip link add host100 type dummy
in_peer ip link set host100 master br100
in_peer ip link add br500 type bridge
in_peer ip link set br500 master tenant-a addrgenmode none
in_peer ip link set br500 address 02:00:5e:00:02:aa
in_peer ip link add vxlan500 type vxlan id 50100 local 10.0.0.2 dstport 4789 nolearning
in_peer ip link set vxlan500 master br500 addrgenmode none
for l in br100 vxlan100 host100 br500 vxlan500; do in_peer ip link set "$l" up; done
# A local host behind FRR's VTEP: its MAC on a bridge port, its IP on the SVI.
in_peer bridge fdb add "$FRR_MAC" dev host100 master static
in_peer ip neigh add 10.100.0.21 lladdr "$FRR_MAC" dev br100 nud permanent
FRR_RMAC=02:00:5e:00:02:aa

cat >"$CASE_DIR/frr/frr.conf" <<EOF
frr defaults traditional
hostname peer
vrf tenant-a
 vni 50100
exit-vrf
router bgp 65010
 bgp router-id 10.0.0.2
 no bgp default ipv4-unicast
 timers bgp 10 30
 neighbor 10.0.0.1 remote-as 65010
 neighbor 10.0.0.1 timers connect 5
 address-family l2vpn evpn
  neighbor 10.0.0.1 activate
  advertise-all-vni
 exit-address-family
exit
router bgp 65010 vrf tenant-a
 bgp router-id 10.0.0.2
 no bgp network import-check
 address-family ipv4 unicast
  network 10.32.0.0/24
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
EOF
frr_start bgpd

pcap_start
wren_start

check_within 30 est "Wren: EVPN session to FRR Established" \
  out_has '10\.0\.0\.2 AS 65010 Established' wren_cli show bgp neighbors
check_within 20 peer-evpn-cap "FRR: L2VPN EVPN negotiated with Wren" \
  out_has 'L2VPN EVPN: advertised and received' vtysh -c "show bgp neighbors 10.0.0.1"

# --- Wren learned FRR's routes -------------------------------------------------
check_within 20 rib-t2-mac "Wren: FRR type-2 for $FRR_MAC" \
  out_has "\[2\]:.*$FRR_MAC" wren_cli show bgp evpn
check_within 10 rib-t2-macip "Wren: FRR type-2 MAC/IP $FRR_MAC/10.100.0.21" \
  out_has "\[2\]:.*$FRR_MAC.*10\.100\.0\.21" wren_cli show bgp evpn
check_within 10 rib-t3 "Wren: FRR type-3 IMET for VTEP 10.0.0.2" \
  out_has '\[3\]:.*10\.0\.0\.2' wren_cli show bgp evpn
check_within 10 rib-t5 "Wren: FRR type-5 10.32.0.0/24" \
  out_has '\[5\]:.*10\.32\.0\.0/24' wren_cli show bgp evpn
check_within 10 evi-mac "Wren MAC-VRF: $FRR_MAC -> vtep 10.0.0.2" \
  out_has "$FRR_MAC -> vtep 10\.0\.0\.2" wren_cli show evpn
check_within 10 evi-flood "Wren MAC-VRF: flood -> 10.0.0.2" \
  out_has 'flood -> 10\.0\.0\.2' wren_cli show evpn
check_within 10 ipvrf "Wren IP-VRF: 10.32.0.0/24 -> vtep 10.0.0.2 router-mac $FRR_RMAC" \
  out_has "prefix 10\.32\.0\.0/24 -> vtep 10\.0\.0\.2 router-mac $FRR_RMAC" wren_cli show evpn
timeout 3 "$WREN" --socket "$WREN_SOCK" monitor evpn >"$CASE_DIR/wren-monitor-evpn.txt" 2>&1 || true
check monitor-mac "monitor evpn streams FRR's MAC" \
  grep -Eq "\+ evpn vni 10100 mac $FRR_MAC .*vtep 10\.0\.0\.2" "$CASE_DIR/wren-monitor-evpn.txt"
check monitor-flood "monitor evpn streams FRR's flood VTEP" \
  grep -q "+ evpn vni 10100 flood 10.0.0.2" "$CASE_DIR/wren-monitor-evpn.txt"
check monitor-prefix "monitor evpn streams FRR's tenant prefix" \
  grep -Eq "\+ evpn l3vni 50100 prefix 10\.32\.0\.0/24 vtep 10\.0\.0\.2 router-mac $FRR_RMAC" "$CASE_DIR/wren-monitor-evpn.txt"

# --- FRR learned Wren's routes, and built its data plane from them -------------
check_within 10 peer-t2 "FRR: Wren type-2 $WREN_MAC/10.100.0.11" \
  out_has "\[2\]:.*\[$WREN_MAC\]:\[32\]:\[10\.100\.0\.11\]" vtysh -c "show bgp l2vpn evpn"
check_within 10 peer-t3 "FRR: Wren type-3 IMET 10.0.0.1" \
  out_has '\[3\]:.*\[10\.0\.0\.1\]' vtysh -c "show bgp l2vpn evpn"
check_within 10 peer-t5 "FRR: Wren type-5 10.31.0.0/24" \
  out_has '\[5\]:.*\[10\.31\.0\.0\]' vtysh -c "show bgp l2vpn evpn"
check_within 10 peer-fdb "FRR kernel: $WREN_MAC on vxlan100 dst 10.0.0.1" \
  out_has "$WREN_MAC .*dst 10\.0\.0\.1" in_peer bridge fdb show dev vxlan100
check_within 10 peer-flood "FRR kernel: flood entry to 10.0.0.1 on vxlan100" \
  out_has '00:00:00:00:00:00 .*dst 10\.0\.0\.1' in_peer bridge fdb show dev vxlan100
check_within 10 peer-vrf-route "FRR kernel: 10.31.0.0/24 via 10.0.0.1 in VRF tenant-a" \
  out_has '10\.31\.0\.0/24 .*via 10\.0\.0\.1 dev br500' in_peer ip route show vrf tenant-a
check_within 10 peer-rmac "FRR kernel: Wren's router MAC as the next hop's neighbour" \
  out_has "10\.0\.0\.1 .*lladdr $WREN_RMAC" in_peer ip neigh show dev br500

evpn_snapshot() {
  vtysh -c "show bgp l2vpn evpn" >"$1/vtysh-show-bgp-l2vpn-evpn.txt"
  vtysh -c "show evpn vni detail" >"$1/vtysh-show-evpn-vni-detail.txt"
  vtysh -c "show evpn mac vni all" >"$1/vtysh-show-evpn-mac.txt"
  vtysh -c "show bgp vrf tenant-a ipv4 unicast" >"$1/vtysh-show-bgp-vrf-tenant-a.txt"
  wren_cli show bgp evpn >"$1/wren-show-bgp-evpn.txt"
  wren_cli show evpn >"$1/wren-show-evpn.txt"
  in_peer bridge fdb show >"$1/peer-bridge-fdb.txt" 2>&1
  in_peer ip route show vrf tenant-a >"$1/peer-ip-route-vrf-tenant-a.txt" 2>&1
  in_peer ip neigh show >"$1/peer-ip-neigh.txt" 2>&1
}
SNAPSHOT_EXTRA=(evpn_snapshot)
snapshot converged
interop_finish
