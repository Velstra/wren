#!/usr/bin/env bash
# Interop case: withdrawals in Babel (RFC 8966), IPv6. Wren retracts its external
# route with an infinite metric, and so does BIRD. FRR simply stops announcing a
# static route that is gone: the route has to expire at Wren, after 3.5 of the
# announced update intervals of 16 s (section 3.5.3 and appendix B).
#
# Usage: bash scripts/interop/babel-withdraw.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main babel-withdraw "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/babel-lib.sh
source "$INTEROP_LIB_DIR/babel-lib.sh"

IGP=babel FAMS=6
babel_start
if [[ "$PEER" == frr ]]; then
  what="Wren never expires a Babel route, so one that the peer stops announcing without a retraction stays for ever"
else
  what="Wren ignores a retraction unless the originator's Router-ID TLV precedes it in the packet (RFC 8966 section 4.6.9: not used in a retraction)"
fi
interop_known_fail "wd-peer-gone6 wd-peer-dead6" "$what" in_wren_rib "${PEER_NET[6]}"
igp_converged up 40
igp_withdraw 75
interop_finish
