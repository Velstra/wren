#!/usr/bin/env bash
# Interop case: a router that crashes and is back within a second under Babel, first
# the peer, then Wren, and announces another external prefix than before. The other
# side still holds the old announcement and has not noticed a failure.
#
# With FRR only Wren restarts: FRR starts at a random sequence number, half of the
# time an older one than before, which has to be refused for three minutes (RFC 8966
# section 3.5.1), and it does not answer the request for a newer one.
#
# Usage: bash scripts/interop/babel-quick-restart.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main babel-quick-restart "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/babel-lib.sh
source "$INTEROP_LIB_DIR/babel-lib.sh"

IGP=babel FAMS=6
babel_start
if [[ "$PEER" == bird ]]; then
  interop_known_fail peer-old6 \
    "Wren never expires a Babel route, so the one that the restarted peer no longer announces stays for ever" \
    in_wren_rib 2001:db8:22:5::/64
fi
igp_converged up 40
if [[ "$PEER" == bird ]]; then igp_quick_peer 75; fi
# FRR keeps a route for almost two minutes unless it notices the restart.
igp_quick_wren 150
interop_finish
