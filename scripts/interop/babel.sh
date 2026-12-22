#!/usr/bin/env bash
# Interop case: Babel (RFC 8966) for IPv6: exchange, restart of Wren and of
# BIRD.
# Topology and phases: igp.sh. See babel-dual for IPv4, babel-withdraw and babel-flap. Wren has no Babel authentication
# (RFC 8967), so that is not covered.
#
# Usage: bash scripts/interop/babel.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main babel "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/babel-lib.sh
source "$INTEROP_LIB_DIR/babel-lib.sh"

IGP=babel FAMS=6
babel_start
if [[ "$PEER" == bird ]]; then
  interop_known_fail peer-restart-rib6 "$BABEL_INFEASIBLE" babel_no_route
fi
igp_converged up 40
igp_restart_wren 60
# A restarted BIRD announces its routes with the sequence number it had before. FRR
# picks a random one; if that is older, the routes are rightly infeasible until the
# source entry expires after 3 minutes (section 3.2.5), so there is nothing to check.
if [[ "$PEER" == bird ]]; then igp_restart_peer 60; fi
interop_finish
