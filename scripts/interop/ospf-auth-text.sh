#!/usr/bin/env bash
# Interop case: OSPFv2 with a simple password (RFC 2328 appendix D.2). With the same
# password the adjacency forms and routes are exchanged; with different ones there
# is no adjacency and no route for a full window.
#
# Usage: bash scripts/interop/ospf-auth-text.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-auth-text "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_AUTH=text
ospf_start
igp_converged text 30
ospf_auth_round text-wrong text wrongkey
interop_finish
