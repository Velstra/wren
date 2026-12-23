#!/usr/bin/env bash
# Interop case: an OSPFv2 not-so-stubby area behind Wren, its border router. The third
# router is the ASBR in the NSSA, and the peer has to use what Wren translates to type 5.
# For that Wren has to be an ASBR in the backbone (RFC 3101 section 3.1). Topology:
# ospf-areas-lib.sh, border.
#
# Usage: bash scripts/interop/ospf-areas-nssa.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-areas-nssa "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"
# shellcheck source=scripts/interop/ospf-areas-lib.sh
source "$INTEROP_LIB_DIR/ospf-areas-lib.sh"

IGP=ospf FAMS=4 AREAS_ROLE=border AREAS_NSSA=1
areas_start
require_within 60 adj "Wren and the peer are adjacent" adjacent
check_within 40 peer-area1 "peer: ${THIRD_NET[4]}, a network of the NSSA" in_peer_all 4 "${THIRD_NET[4]}"
check_within 20 third-area3 "third router: ${PEER_NET[4]}, a network of area 3 behind the peer" as_third in_peer_all 4 "${PEER_NET[4]}"
check_within 20 peer-type5 "peer: ${THIRD_EXT[4]} as a type-5 LSA" ospf_peer_type5 "${THIRD_EXT[4]%/*}"
check_within 20 peer-ext "peer: ${THIRD_EXT[4]}, external, in RIB and FIB" in_peer_all 4 "${THIRD_EXT[4]}"
check_within 5 fwd "the peer reaches the third router's external network" peer_ping "${PEER_ADDR[4]}" "${THIRD_EXT_ADDR[4]}"
igp_snapshot up
as_third areas_third_ext withdraw
check_within 20 gone "the peer loses the external network when it is withdrawn" gone_from_peer 4 "${THIRD_EXT[4]}"
interop_finish
