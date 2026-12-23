#!/usr/bin/env bash
# Interop case: networks with the same address and different masks in summaries (type 3),
# also after a restart of Wren, and in an NSSA (type 7), translated to type 5 by the peer
# and then by Wren.
#
# Usage: bash scripts/interop/ospf-ids-area.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-ids-area "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/ospf-ids-lib.sh
source "$INTEROP_LIB_DIR/ospf-ids-lib.sh"

# Both sides are border routers with a /24 and a /16 in their own area.
IGP_EXT=0 SECOND_STUB=1 WREN_STUB_AREA=0.0.0.1 PEER_STUB_AREA=0.0.0.2
igp_topology
ip link add dum1 type dummy
in_peer ip link add dum1 type dummy
ip link set dum1 up
in_peer ip link set dum1 up
ip addr add 10.11.128.1/16 dev dum1
in_peer ip addr add 10.22.128.1/16 dev dum1
ids_wren_conf
ids_peer_conf
igp_peer_start
pcap_start
wren_start
require_within 40 sum-adj "adjacency complete on both sides" adjacent
check_within 20 sum-peer "peer: 10.11.0.0/16 and /24 in RIB and FIB" ids_at_peer 10.11.0.0/16 10.11.0.0/24
check_within 20 sum-wren "Wren: 10.22.0.0/16 and /24 in RIB and FIB" ids_at_wren 10.22.0.0/16 10.22.0.0/24
igp_snapshot summaries
SECOND_STUB=0
ip link del dum1
ids_wren_restart
check_within 60 sum-gone "restarted without the /16: it left the peer's RIB and FIB" gone_from_peer 4 10.11.0.0/16
check_within 20 sum-stay "restarted without the /16: the peer has the /24" eval 'adjacent && ids_at_peer 10.11.0.0/24'
igp_snapshot summaries-restart
in_peer ip link del dum1

# Type 7 of Wren, translated by the peer.
IGP_EXT=1 OSPF_AREA=0.0.0.1 OSPF_AREA_KIND=nssa WREN_STUB_AREA="" PEER_STUB_AREA=0.0.0.0
WREN_STATICS=(44.0.0.0/16 44.0.0.0/8 44.0.0.0/24) PEER_STATICS=(45.0.0.0/12)
ids_again
require_within 40 nssa-adj "NSSA: adjacency complete on both sides" adjacent
check_within 20 nssa-peer "NSSA: the peer has Wren's three networks" ids_at_peer "${WREN_STATICS[@]}"
igp_snapshot nssa

# Type 7 of the peer, translated by Wren. The masks are no /8, /16 or /24: these have the
# same checksum, and FRR reuses an LSA's ID and sequence number for another network, so
# nobody could tell the two apart. FRR may announce only some, so count what it announces.
PEER_STUB_AREA="" WREN_STUB_AREA=0.0.0.0
ids_again
require_within 40 border-adj "NSSA border: adjacency complete on both sides" adjacent
ids_peer_add 45.0.0.0/20
ids_peer_add 45.0.0.0/28
sleep 10
EXPECTED=("${PEER_STATICS[@]}")
if [[ "$PEER" == frr ]]; then
  vtysh -c "show ip ospf database nssa-external self-originate" >"$CASE_DIR/frr-type7.txt"
  mapfile -t EXPECTED < <(sed -n 's#.*Network Mask: /\([0-9]*\).*#45.0.0.0/\1#p' "$CASE_DIR/frr-type7.txt")
fi
say "the peer announces: ${EXPECTED[*]}"
translated() { [[ "$(ids_of_wren as-external '45\.' | wc -l)" == "${#EXPECTED[@]}" ]]; }
check border-any "NSSA border: the peer announces at least two of its networks" test "${#EXPECTED[@]}" -ge 2
check_within 20 border-wren "NSSA border: Wren has what the peer announces" ids_at_wren "${EXPECTED[@]}"
check_within 10 border-type5 "NSSA border: Wren announces a type-5 LSA for each" translated
check_within 20 border-peer "NSSA border: the peer has Wren's three networks" ids_at_peer "${WREN_STATICS[@]}"
igp_snapshot border
interop_finish
