#!/usr/bin/env bash
# Interop case: RIPng (RFC 2080). Topology and phases: igp.sh. RIPng has no
# adjacency, so the routes are the only state there is.
#
# Usage: bash scripts/interop/ripng.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ripng "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/rip-lib.sh
source "$INTEROP_LIB_DIR/rip-lib.sh"

IGP=ripng FAMS=6
rip_start
igp_lifecycle 40
interop_finish
