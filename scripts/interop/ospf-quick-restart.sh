#!/usr/bin/env bash
# Interop case: a router that crashes and is back within a second under OSPFv2, first
# the peer, then Wren, and announces another external prefix than before. The other
# side still holds the old announcement and has not noticed a failure.
#
# Usage: bash scripts/interop/ospf-quick-restart.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-quick-restart "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
ospf_start
igp_converged up 30
igp_quick_restart 40
interop_finish
