#!/usr/bin/env bash
# Interop case: a link flap under Babel (RFC 8966), IPv6: down for 3 s, once at each
# end, and then for 20 s, longer than the 16 s after which Wren drops a silent
# neighbour. The routes have to come back although the peer announces them with the
# same sequence number as before.
#
# Usage: bash scripts/interop/babel-flap.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main babel-flap "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/babel-lib.sh
source "$INTEROP_LIB_DIR/babel-lib.sh"

IGP=babel FAMS=6
babel_start
interop_known_fail "flap-peer flap-wren flap-long" "$BABEL_INFEASIBLE" babel_no_route
igp_converged up 40
igp_flap 40
igp_link_flap peer 20
require_within 40 flap-long "link down for 20 s at peer: routes and forwarding return" igp_routes_back
igp_snapshot flapped-long
interop_finish
