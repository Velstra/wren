#!/usr/bin/env bash
# Interop case: an OSPFv2 AS-external route with a forwarding address. The peer
# redistributes a static route whose next hop is a third router on the shared link,
# so its type-5 LSA names that router (RFC 2328 section 12.4.4.1), and Wren has to
# send traffic there directly (section 16.4 (3)). A static neighbour entry lets the
# peer stand in for the third router, which nobody plays here.
#
# Usage: bash scripts/interop/ospf-forward-addr.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-forward-addr "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_TYPE=broadcast
PEER_EXT_VIA=10.0.0.9
ospf_start
ip neigh replace 10.0.0.9 lladdr 02:00:00:00:00:02 dev "$WREN_IF" nud permanent
in_peer ip neigh replace 10.0.0.9 lladdr 02:00:00:00:00:01 dev "$PEER_IF" nud permanent
interop_known_fail "fa-fib fa-fwd" "Wren ignores an AS-external LSA with a forwarding address, without a log line" \
  out_has "as-external .*id ${PEER_EXT[4]%/*} adv-router ${PEER_RID//./\\.} " wren_cli show ospf database
require_within 40 adj "adjacency complete on both sides" adjacent
check_within 20 fa-lsa "Wren: the AS-external LSA of ${PEER_EXT[4]} is in the database" \
  out_has "as-external .*id ${PEER_EXT[4]%/*} adv-router ${PEER_RID//./\\.} " wren_cli show ospf database
check_within 20 fib "Wren: ${PEER_NET[4]} in the FIB" in_wren_fib 4 "${PEER_NET[4]}"
check_within 20 fa-fib "Wren: ${PEER_EXT[4]} via the forwarding address in the FIB" \
  out_has 'via 10\.0\.0\.9 ' ip -4 route show "${PEER_EXT[4]}"
check_within 5 fa-fwd "Wren reaches ${PEER_EXT_ADDR[4]}" ping_from "${WREN_ADDR[4]}" "${PEER_EXT_ADDR[4]}"
igp_snapshot up
interop_finish
