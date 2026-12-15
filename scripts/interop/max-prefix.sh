#!/usr/bin/env bash
# Interop case: maximum-prefix limit (RFC 4486 Cease subcode 1) toward an
# independent peer.
#
#   Wren  AS 65001  wren0 10.0.0.1/24 2001:db8::1/64
#   peer  AS 65002  peer0 10.0.0.2/24 2001:db8::2/64
#
# The peer announces three IPv4 and three IPv6 prefixes, one family per session.
#   IPv4 session  max-prefix = 5  -> under the limit: Established, all three in
#                                    Wren's RIB and FIB
#   IPv6 session  max-prefix = 2  -> over the limit: Wren sends a Cease
#                                    "Maximum Number of Prefixes Reached", the
#                                    session stays down, and none of the three
#                                    prefixes remains in Wren's RIB or FIB
# The peer's own record of the NOTIFICATION it received confirms the wire format.
#
# Usage: bash scripts/interop/max-prefix.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main max-prefix "$@"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 30
ebgp-require-policy = false
[[bgp.neighbor]]
address    = "10.0.0.2"
remote-as  = 65002
max-prefix = 5
[[bgp.neighbor]]
address    = "2001:db8::2"
remote-as  = 65002
max-prefix = 2
EOF

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip -6 addr add 2001:db8::1/64 dev "$WREN_IF" nodad
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip -6 addr add 2001:db8::2/64 dev "$PEER_IF" nodad

if [[ "$PEER" == frr ]]; then
  cat >"$CASE_DIR/frr/frr.conf" <<EOF
frr defaults traditional
hostname peer
router bgp 65002
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 no bgp default ipv4-unicast
 timers bgp 10 30
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 timers connect 5
 neighbor 2001:db8::1 remote-as 65001
 neighbor 2001:db8::1 timers connect 5
 address-family ipv4 unicast
  network 10.22.1.0/24
  network 10.22.2.0/24
  network 10.22.3.0/24
  neighbor 10.0.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:22:1::/64
  network 2001:db8:22:2::/64
  network 2001:db8:22:3::/64
  neighbor 2001:db8::1 activate
 exit-address-family
EOF
  frr_start bgpd
else
  cat >"$CASE_DIR/bird.conf" <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.0.0.2;
protocol device {}
protocol static { ipv4; route 10.22.1.0/24 unreachable; route 10.22.2.0/24 unreachable;
                  route 10.22.3.0/24 unreachable; }
protocol static { ipv6; route 2001:db8:22:1::/64 unreachable; route 2001:db8:22:2::/64 unreachable;
                  route 2001:db8:22:3::/64 unreachable; }
protocol bgp wren4 {
  local 10.0.0.2 as 65002;
  neighbor 10.0.0.1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv4 { import all; export where source = RTS_STATIC; };
}
protocol bgp wren6 {
  local 2001:db8::2 as 65002;
  neighbor 2001:db8::1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  ipv6 { import all; export where source = RTS_STATIC; };
}
EOF
  bird_start
fi

pcap_start
wren_start

check_within 30 under-est "under the limit: IPv4 session Established" \
  out_has '10\.0\.0\.2 AS 65002 Established' wren_cli show bgp neighbors
for n in 1 2 3; do
  check_within 10 "under-fib-$n" "under the limit: 10.22.$n.0/24 in Wren's FIB" \
    out_has "10\.22\.$n\.0/24 via 10\.0\.0\.2 dev $WREN_IF proto bgp" ip -4 route show "10.22.$n.0/24"
done

# The IPv6 session goes over its limit as soon as the third prefix arrives.
over_reset() {
  if [[ "$PEER" == frr ]]; then
    vtysh -c "show bgp neighbors 2001:db8::1" | grep -qi 'Maximum Number of Prefixes Reached'
  else
    birdc show protocols all wren6 | grep -qi 'maximum number of prefixes'
  fi
}
check_within 30 over-notify "over the limit: the peer received Cease/Maximum Number of Prefixes Reached" \
  over_reset
check over-down "over the limit: IPv6 session not Established on Wren" \
  bash -c '! "$0" --socket "$1" show bgp neighbors | grep -q "2001:db8::2 AS 65002 Established"' "$WREN" "$WREN_SOCK"
# And it stays down: the peer retries (connect-retry 5 s), Wren keeps refusing.
sleep 12
check over-stays-down "over the limit: still not Established 12 s later" \
  bash -c '! "$0" --socket "$1" show bgp neighbors | grep -q "2001:db8::2 AS 65002 Established"' "$WREN" "$WREN_SOCK"
check over-rib "over the limit: none of 2001:db8:22:{1,2,3}::/64 in Wren's RIB" \
  bash -c '! "$0" --socket "$1" show bgp | grep -q "2001:db8:22:"' "$WREN" "$WREN_SOCK"
check over-fib "over the limit: none of them in the FIB" \
  bash -c '! ip -6 route show proto bgp | grep -q "2001:db8:22:"'
check under-still "the IPv4 session was not affected" \
  out_has '10\.0\.0\.2 AS 65002 Established' wren_cli show bgp neighbors

snapshot final
interop_finish
