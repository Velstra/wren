#!/usr/bin/env bash
# Interop case: the attached bit of IS-IS (ISO/IEC 10589 section 7.2.9). A level-1-2
# router that reaches another area at level 2 sets it, and a level-1 router then has
# a default route to it. Wren takes the first role, then the second. Three routers on
# one LAN (lan-lib.sh): the area 49.0001, and the third router in area 49.0002.
#
# Usage: bash scripts/interop/isis-attached.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main isis-attached "$@"
[[ "$PEER" == frr ]] || interop_na "BIRD does not implement IS-IS"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/isis-lib.sh
source "$INTEROP_LIB_DIR/isis-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"

IGP=isis FAMS=4 IGP_EXT=0 ISIS_TYPE=broadcast
wren_default() { out_has "via 10\\.0\\.0\\.2 dev $WREN_IF proto isis" ip -4 route show default; }
peer_default() { out_has "via 10\\.0\\.0\\.1 dev $PEER_IF" in_peer ip -4 route show default; }

# --- Wren joins the areas ------------------------------------------------------------
WREN_AREA=49.0001 PEER_AREA=49.0001 THIRD_AREA=49.0002
WREN_LEVEL=l1l2 PEER_LEVEL=level-1 THIRD_LEVEL=level-2-only
lan_start
interop_known_fail "wren-l12 wren-l12-l1 wren-l12-l2 wren-l12-far wren-l12-gone wren-l12-back wren-l1 wren-l1-far" \
  "$ISIS_NEXTHOP; and the attached bit does not follow the reachability of the other area" isis_no_nexthop
require_within 40 wren-l12 "the level-1 peer has a default route to Wren" peer_default
require_within 20 wren-l12-l1 "Wren: the peer's network in the FIB" in_wren_fib 4 "${PEER_NET[4]}"
require_within 20 wren-l12-l2 "Wren: the third router's network in the FIB" in_wren_fib 4 "${THIRD_NET[4]}"
require_within 20 wren-l12-far "the peer reaches the other area through Wren" peer_ping "${PEER_ADDR[4]}" "${THIRD_ADDR[4]}"
check wren-l12-self "Wren itself has no default route" not out_has default ip -4 route show proto isis
igp_snapshot wren-l12
lan_cut third
require_within 30 wren-l12-gone "the other area is cut off: the peer's default route is gone" not peer_default
lan_heal third
require_within 30 wren-l12-back "the other area is back: the peer has the default route again" peer_default

# --- the peer joins the areas --------------------------------------------------------
# FRR does not announce Wren's level-1 network at level 2, so give the third router
# the way back.
as_third in_peer ip route add "${WREN_NET[4]}" via 10.0.0.2
WREN_LEVEL=l1 PEER_LEVEL=level-1-2
isis_again
require_within 40 wren-l1 "Wren at level 1 has a default route to the peer" wren_default
require_within 20 wren-l1-far "Wren reaches the other area through the peer" ping_from "${WREN_ADDR[4]}" "${THIRD_ADDR[4]}"
igp_snapshot wren-l1
interop_finish
