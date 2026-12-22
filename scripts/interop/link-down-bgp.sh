#!/usr/bin/env bash
# Interop case: eBGP on connected addresses when the link in use fails and there is a second path over
# another router. The traffic has to move within a second when the interface goes
# down or loses the carrier. Topology and method: link-down-lib.sh.
#
# Usage: bash scripts/interop/link-down-bgp.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main link-down-bgp "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"
# shellcheck source=scripts/interop/parallel-lib.sh
source "$INTEROP_LIB_DIR/parallel-lib.sh"
# shellcheck source=scripts/interop/link-down-lib.sh
source "$INTEROP_LIB_DIR/link-down-lib.sh"

IGP=bgp FAMS=4 IGP_EXT=0
wren_conf() {
  cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
$(wren_bfd)
[bgp]
${LINK_DOWN_TIMER:+hold-time = $LINK_DOWN_TIMER}
enabled = true
local-as = 65001
network = ["${WREN_NET[4]}"]
ebgp-require-policy = false
[[bgp.neighbor]]
address = "10.0.0.2"
remote-as = 65002
$(wren_bfd_on)
[[bgp.neighbor]]
address = "10.0.1.2"
remote-as = 65003
$(wren_bfd_on)
CONF
}
peer_conf() {
  local as=65002 wren=10.0.0.1 self=10.0.0.2
  if [[ "$PEER_RID" == "$THIRD_RID" ]]; then as=65003 wren=10.0.1.1 self=10.0.1.2; fi
  if [[ "$PEER" == frr ]]; then
    cat >"$CASE_DIR/frr/frr.conf" <<CONF
frr defaults traditional
hostname peer
$(frr_bfd)
router bgp $as
 bgp router-id $PEER_RID
 no bgp ebgp-requires-policy
 neighbor $wren remote-as 65001
 neighbor $wren timers connect 5
$( (( IGP_BFD )) && echo " neighbor $wren bfd profile fast")
 address-family ipv4 unicast
  network ${PEER_NET[4]}
  network ${BOTH_NET[4]}
 exit-address-family
CONF
  else
    {
      bird_base
      bird_bfd
      cat <<CONF
protocol bgp dut {
  local $self as $as; neighbor $wren as 65001;
  connect retry time 5; error wait time 5, 10; $( (( IGP_BFD )) && echo "bfd on;")
  ipv4 { import all; export where source = RTS_DEVICE; };
}
CONF
    } >"$CASE_DIR/bird.conf"
  fi
}
interop_known_fail "down-outage4 carrier-outage4" "$LINK_DOWN_STAYS" link_down_stays
link_down_case 60
interop_finish
