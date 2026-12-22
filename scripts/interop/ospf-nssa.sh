#!/usr/bin/env bash
# Interop case: an OSPFv2 not-so-stubby area (RFC 3101) over the link, with the area
# border router on either side. Both routers announce an external route. In the area
# it is a type-7 LSA; the border router translates the other side's to type 5.
#
# Usage: bash scripts/interop/ospf-nssa.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-nssa "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_AREA=0.0.0.1 OSPF_AREA_KIND=nssa

# --- the peer is the border router -------------------------------------------------
PEER_STUB_AREA=0.0.0.0
ospf_start
known="wren-abr-type7 wren-abr-fwd-ext"
what="Wren ignores an external LSA with a forwarding address, which every translatable type-7 LSA has (RFC 3101 section 2.3)"
if [[ "$PEER" == frr ]]; then
  known+=" peer-abr-type5"
  what+="; its own type-7 LSA asks for translation (P-bit) with forwarding address 0.0.0.0, so FRR does not translate it"
fi
interop_known_fail "$known" "$what" \
  out_has "nssa-external id ${PEER_EXT[4]%/*} adv-router ${PEER_RID//./\\.} " wren_cli show ospf database
require_within 40 peer-abr-adj "adjacency complete on both sides" adjacent
check_within 20 peer-abr-fib "Wren: inter-area ${PEER_NET[4]} in the FIB" in_wren_fib 4 "${PEER_NET[4]}"
check_within 20 peer-abr-type7 "peer: Wren's external ${WREN_EXT[4]} in RIB and FIB" in_peer_all 4 "${WREN_EXT[4]}"
check_within 20 peer-abr-type5 "peer: Wren's external is translated to type 5" ospf_peer_type5 "${WREN_EXT[4]%/*}"
check_never 5 peer-abr-no-type5 "Wren: no AS-external LSA of the peer in its NSSA database" \
  out_has "as-external .*adv-router ${PEER_RID//./\\.} " wren_cli show ospf database
check_within 5 peer-abr-fwd "forwarding between the stub networks, both directions" both_ways 4
check_within 5 peer-abr-fwd-ext "the peer reaches ${WREN_EXT_ADDR[4]}" peer_ping "${PEER_ADDR[4]}" "${WREN_EXT_ADDR[4]}"
igp_snapshot peer-abr

# --- Wren is the border router ------------------------------------------------------
PEER_STUB_AREA="" WREN_STUB_AREA=0.0.0.0
ospf_again
require_within 40 wren-abr-adj "adjacency complete on both sides" adjacent
check_within 20 wren-abr-inter "peer: inter-area ${WREN_NET[4]} in RIB and FIB" in_peer_all 4 "${WREN_NET[4]}"
check_within 20 wren-abr-type7 "Wren: the peer's external ${PEER_EXT[4]} in the FIB" in_wren_fib 4 "${PEER_EXT[4]}"
check_within 20 wren-abr-type5 "Wren: the peer's external is translated to type 5" \
  out_has "as-external .*id ${PEER_EXT[4]%/*} adv-router ${WREN_RID//./\\.} " wren_cli show ospf database
check_within 5 wren-abr-fwd "forwarding between the stub networks, both directions" both_ways 4
check_within 5 wren-abr-fwd-ext "Wren reaches ${PEER_EXT_ADDR[4]}" ping_from "${WREN_ADDR[4]}" "${PEER_EXT_ADDR[4]}"
igp_snapshot wren-abr
interop_finish
