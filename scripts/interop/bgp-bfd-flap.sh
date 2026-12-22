#!/usr/bin/env bash
# Interop case: BGP with BFD (RFC 5882) over one IPv4 and one IPv6 session, both
# single hop, through link flaps: down for 3 s, three times at each end. Every time
# each BFD session has to come Up once and stay, and the routes have to return.
# The case `bfd` is about a peer whose BFD goes silent.
#
# Usage: bash scripts/interop/bgp-bfd-flap.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main bgp-bfd-flap "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/bfd-lib.sh
source "$INTEROP_LIB_DIR/bfd-lib.sh"

IGP=bgp FAMS="4 6" IGP_EXT=0

cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
[bfd]
min-tx = 200
min-rx = 200
detect-mult = 3
[bgp]
enabled = true
local-as = 65001
hold-time = 90
network = ["${WREN_NET[4]}", "${WREN_NET[6]}"]
next-hop6 = "2001:db8::1"
ebgp-require-policy = false
[[bgp.neighbor]]
address = "10.0.0.2"
remote-as = 65002
bfd = true
[[bgp.neighbor]]
address = "2001:db8::2"
remote-as = 65002
bfd = true
CONF
if [[ "$PEER" == frr ]]; then
  cat >"$CASE_DIR/frr/frr.conf" <<CONF
frr defaults traditional
hostname peer
bfd
 profile fast
  receive-interval 200
  transmit-interval 200
  detect-multiplier 3
 exit
exit
router bgp 65002
 bgp router-id $PEER_RID
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 timers bgp 30 90
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 timers connect 5
 neighbor 10.0.0.1 bfd profile fast
 neighbor 2001:db8::1 remote-as 65001
 neighbor 2001:db8::1 timers connect 5
 neighbor 2001:db8::1 bfd profile fast
 address-family ipv4 unicast
  network ${PEER_NET[4]}
  neighbor 10.0.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  network ${PEER_NET[6]}
  neighbor 2001:db8::1 activate
 exit-address-family
CONF
else
  {
    bird_base
    echo "protocol bfd { interface \"$PEER_IF\" { min rx interval 200 ms; min tx interval 200 ms; multiplier 3; }; }"
    for f in $FAMS; do
      if [[ $f == 4 ]]; then a=10.0.0.1 l=10.0.0.2; else a=2001:db8::1 l=2001:db8::2; fi
      cat <<CONF
protocol bgp dut$f {
  local $l as 65002; neighbor $a as 65001;
  hold time 90; connect retry time 5; error wait time 5, 10; bfd on;
  ipv$f { import all; export where source = RTS_DEVICE; };
}
CONF
    done
  } >"$CASE_DIR/bird.conf"
fi

igp_topology
igp_peer_start bfdd
pcap_start
wren_start
if [[ "$PEER" == frr ]]; then interop_known_fail "up-routes up-bfd flap-bfd flap-routes" "$BFD_LATE_FINAL" bfd_came_up_twice; fi
require_within 40 up-routes "routes of both sides in RIB and FIB, forwarding" igp_routes_back
# FRR replaces its BFD session when BGP comes up (new discriminator), so the first
# start may show one more transition than a flap.
require_within 40 up-bfd "both BFD sessions Up on both ends, for 5 s without a change" bfd_holds
igp_snapshot up
bfd_flaps
igp_snapshot flapped
interop_finish
