#!/usr/bin/env bash
# Interop case: the OSPFv3 authentication trailer (RFC 7166) with HMAC-SHA-256. With
# the same key the adjacency forms and routes are exchanged; with different keys
# there is no adjacency and no route for a full window.
#
# Usage: bash scripts/interop/ospf3-auth.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-auth "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
OSPF_AUTH=hmac-sha256
ospf_start
igp_converged sha256 60
ospf_auth_round sha256-wrong hmac-sha256 wrongkey
interop_finish
