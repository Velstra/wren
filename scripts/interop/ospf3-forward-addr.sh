#!/usr/bin/env bash
# Interop case: an OSPFv3 AS-external route with a forwarding address. The peer
# redistributes a static route whose next hop is a third router on the shared link,
# so its AS-external LSA names that router (RFC 5340 section 4.4.3.5), and Wren has
# to send traffic there directly (RFC 2328 section 16.4 (3)). A static neighbour entry lets the
# peer stand in for the third router, which nobody plays here.
#
# Usage: bash scripts/interop/ospf3-forward-addr.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-forward-addr "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
OSPF_TYPE=broadcast
PEER_EXT_VIA=2001:db8::9
ospf_start
ip neigh replace 2001:db8::9 lladdr 02:00:00:00:00:02 dev "$WREN_IF" nud permanent
in_peer ip neigh replace 2001:db8::9 lladdr 02:00:00:00:00:01 dev "$PEER_IF" nud permanent
interop_known_fail "fa-fib fa-fwd" "Wren ignores an AS-external LSA with a forwarding address, without a log line" adjacent
require_within 70 adj "adjacency complete on both sides" adjacent
check_within 20 fib "Wren: ${PEER_NET[6]} in the FIB" in_wren_fib 6 "${PEER_NET[6]}"
check_within 20 fa-fib "Wren: ${PEER_EXT[6]} via the forwarding address in the FIB" \
  out_has 'via 2001:db8::9 ' ip -6 route show "${PEER_EXT[6]}"
check_within 5 fa-fwd "Wren reaches ${PEER_EXT_ADDR[6]}" ping_from "${WREN_ADDR[6]}" "${PEER_EXT_ADDR[6]}"
igp_snapshot up
interop_finish
