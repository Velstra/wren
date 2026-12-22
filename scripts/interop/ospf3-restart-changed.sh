#!/usr/bin/env bash
# Interop case: Wren crashes under OSPFv3 and is back within a second with another metric and
# one external network less. Its LSAs start at the first sequence number again, so the
# peer's old copies have the same numbers and may count as newer (RFC 2328 section 13.1).
# Wren has to supersede them at once (section 13.4), not at the next refresh.
#
# Usage: bash scripts/interop/ospf3-restart-changed.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-restart-changed "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
ospf_restart_changed 60
interop_finish
