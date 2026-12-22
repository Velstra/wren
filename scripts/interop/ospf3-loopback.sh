#!/usr/bin/env bash
# Interop case: the router address on `lo`. An interface in loopback state is
# announced as a host route (RFC 5340 section 4.4.3.9), so each side must learn the
# other's loopback address as a /128 and reach it.
#
# Usage: bash scripts/interop/ospf3-loopback.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-loopback "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6 IGP_EXT=0
WREN_STUB_IF=lo PEER_STUB_IF=lo
ospf_loopback_case
