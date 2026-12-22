#!/usr/bin/env bash
# Interop case: two external networks with the same address and different masks in
# OSPFv2, 10.x.8.0/24 and 10.x.8.0/22. An LSA is identified by the network address
# alone, so its originator has to give one of them another Link State ID (RFC 2328
# appendix E). Both have to arrive, in both directions, and each has to go alone.
#
# Usage: bash scripts/interop/ospf-same-address.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-same-address "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
WREN_EXT[4]=10.11.8.0/24 WREN_EXT_ADDR[4]=10.11.8.1
PEER_EXT[4]=10.22.8.0/24 PEER_EXT_ADDR[4]=10.22.8.1
igp_topology
ip addr add 10.11.9.1 dev lo
in_peer ip addr add 10.22.9.1 dev lo
wren_conf 10.11.8.0/24 10.11.8.0/22
peer_conf
if [[ "$PEER" == frr ]]; then echo "ip route 10.22.8.0/22 blackhole" >>"$CASE_DIR/frr/frr.conf"
else echo "protocol static wide { ipv4; route 10.22.8.0/22 blackhole; }" >>"$CASE_DIR/bird.conf"; fi
igp_peer_start
pcap_start
wren_start
interop_known_fail "peer-wide fwd-wide" "Wren gives both networks the same Link State ID, so only the one it originated last is announced" \
  not out_has "^as-external external id 10.11.(8.255|9|11).* adv-router $WREN_RID" wren_cli show ospf database
wren_has() { in_wren_rib "$1" && in_wren_fib 4 "$1"; }
igp_converged up 30
check_within 10 wren-wide "Wren: 10.22.8.0/22 in RIB and FIB" wren_has 10.22.8.0/22
check_within 10 peer-wide "peer: 10.11.8.0/22 in RIB and FIB" in_peer_all 4 10.11.8.0/22
check_within 5 fwd-wide "forwarding to the wider networks, both directions" \
  eval 'ping_from "${WREN_ADDR[4]}" 10.22.9.1 && peer_ping "${PEER_ADDR[4]}" 10.11.9.1'
igp_snapshot both

# The narrow one goes, the wide one stays; then the other way round.
igp_peer_ext withdraw
wren_conf 10.11.8.0/22
wren_reload
check_within 20 narrow-gone-wren "narrow network withdrawn: 10.22.8.0/24 left Wren's RIB and FIB" gone_from_wren 4 10.22.8.0/24
check_within 20 narrow-gone-peer "narrow network withdrawn: 10.11.8.0/24 left the peer's RIB and FIB" gone_from_peer 4 10.11.8.0/24
check_within 10 narrow-keep-wren "narrow network withdrawn: Wren keeps 10.22.8.0/22" wren_has 10.22.8.0/22
check_within 10 narrow-keep-peer "narrow network withdrawn: the peer keeps 10.11.8.0/22" in_peer_all 4 10.11.8.0/22
igp_peer_ext announce
if [[ "$PEER" == frr ]]; then frr_conf "no ip route 10.22.8.0/22 blackhole"; else birdc disable wide; fi >>"$CASE_DIR/peer-ext.log"
wren_conf 10.11.8.0/24
wren_reload
check_within 20 wide-gone-wren "wide network withdrawn: 10.22.8.0/22 left Wren's RIB and FIB" gone_from_wren 4 10.22.8.0/22
check_within 20 wide-gone-peer "wide network withdrawn: 10.11.8.0/22 left the peer's RIB and FIB" gone_from_peer 4 10.11.8.0/22
check_within 10 wide-keep-wren "wide network withdrawn: Wren has 10.22.8.0/24" wren_has 10.22.8.0/24
check_within 10 wide-keep-peer "wide network withdrawn: the peer has 10.11.8.0/24" in_peer_all 4 10.11.8.0/24
igp_snapshot swapped
interop_finish
