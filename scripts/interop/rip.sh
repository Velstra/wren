#!/usr/bin/env bash
# Interop case: RIPv2 (RFC 2453). Topology and phases: igp.sh. RIP has no
# adjacency, so the routes are the only state there is. Wren has no RIP
# authentication, so that is not covered.
#
# Usage: bash scripts/interop/rip.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main rip "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/rip-lib.sh
source "$INTEROP_LIB_DIR/rip-lib.sh"

IGP=rip FAMS=4
rip_start
igp_lifecycle 40
interop_finish
