#!/usr/bin/env bash
# Interop case: an OSPFv2 stub area (RFC 2328 section 3.6) over the link, with the
# area border router on either side. The router inside learns a default route
# instead of the external route that the border router announces to the backbone.
#
# Usage: bash scripts/interop/ospf-stub.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-stub "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_AREA=0.0.0.1 OSPF_AREA_KIND=stub

# --- the peer is the border router -------------------------------------------------
PEER_STUB_AREA=0.0.0.0
ospf_start
require_within 40 peer-abr-adj "adjacency complete on both sides" adjacent
check_within 20 peer-abr-default "Wren: default route from the border router in the FIB" in_wren_fib 4 default
check_within 20 peer-abr-inter "Wren: inter-area ${PEER_NET[4]} in the FIB" in_wren_fib 4 "${PEER_NET[4]}"
check_never 5 peer-abr-no-ext "Wren: no external route in a stub area" in_wren_rib "${PEER_EXT[4]}"
check peer-abr-no-lsa "Wren: no AS-external LSA of the peer in the database" not out_has "external .*adv-router ${PEER_RID//./\\.} " wren_cli show ospf database
check_within 20 peer-abr-peer "peer: ${WREN_NET[4]} in RIB and FIB" in_peer_all 4 "${WREN_NET[4]}"
check_within 5 peer-abr-fwd "forwarding between the stub networks, both directions" both_ways 4
check_within 5 peer-abr-fwd-ext "Wren reaches ${PEER_EXT_ADDR[4]} over the default route" ping_from "${WREN_ADDR[4]}" "${PEER_EXT_ADDR[4]}"
igp_snapshot peer-abr

# --- Wren is the border router ------------------------------------------------------
# The peer has no other area now, so it may not redistribute (BIRD refuses to start).
PEER_STUB_AREA="" WREN_STUB_AREA=0.0.0.0 PEER_ASBR=0
ospf_again
require_within 40 wren-abr-adj "adjacency complete on both sides" adjacent
check_within 20 wren-abr-default "peer: default route from Wren in RIB and FIB" in_peer_default
check_within 20 wren-abr-inter "peer: inter-area ${WREN_NET[4]} in RIB and FIB" in_peer_all 4 "${WREN_NET[4]}"
check_never 5 wren-abr-no-ext "peer: no external route in a stub area" in_peer_rib 4 "${WREN_EXT[4]}"
check_within 20 wren-abr-fib "Wren: ${PEER_NET[4]} in the FIB" in_wren_fib 4 "${PEER_NET[4]}"
check_within 5 wren-abr-fwd "forwarding between the stub networks, both directions" both_ways 4
check_within 5 wren-abr-fwd-ext "the peer reaches ${WREN_EXT_ADDR[4]} over the default route" peer_ping "${PEER_ADDR[4]}" "${WREN_EXT_ADDR[4]}"
igp_snapshot wren-abr
interop_finish
