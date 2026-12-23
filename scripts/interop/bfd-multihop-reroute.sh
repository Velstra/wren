#!/usr/bin/env bash
# Interop case: a multihop BFD session (RFC 5883) whose packets take another way in
# the middle. eBGP multihop between loopbacks, over IPv4 and IPv6, with BFD at
# 300 ms x 3 and a BGP hold time of 90 s, and a choice of two routers in between:
#
#   wren0 10.0.1.1 --- 10.0.1.2 R1 10.0.2.2 --- 10.0.2.1 peer0
#   wren1 10.0.3.1 --- 10.0.3.2 R2 10.0.4.2 --- 10.0.4.1 peer1
#   loopbacks: Wren 10.11.0.1 2001:db8:11::1, peer 10.22.0.1 2001:db8:22::1
#
#   1. up over R1, on UDP port 4784 in both directions and never on 3784
#   2. both ends change to R2
#   3. only Wren goes back to R1: the two directions take different ways
#   4. R1 fails silently, and Wren's route changes to R2 before the detection time
#      is over
#   5. R2 fails as well: BFD and BGP go down within seconds, and come back
# From 2 to 4 no session may leave Up, on either end.
#
# Usage: bash scripts/interop/bfd-multihop-reroute.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main bfd-multihop-reroute "$@"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "10.11.0.1"
[bfd.multihop]
min-tx = 300
min-rx = 300
detect-mult = 3
[bgp]
enabled = true
local-as = 65001
hold-time = 90
network = ["10.11.5.1/32"]
ebgp-require-policy = false
[[bgp.neighbor]]
address = "10.22.0.1"
remote-as = 65002
update-source = "10.11.0.1"
ebgp-multihop = 2
bfd = true
[[bgp.neighbor]]
address = "2001:db8:22::1"
remote-as = 65002
update-source = "2001:db8:11::1"
ebgp-multihop = 2
bfd = true
CONF

if [[ "$PEER" == frr ]]; then
  {
    cat <<CONF
frr defaults traditional
hostname peer
bfd
 profile fast
  receive-interval 300
  transmit-interval 300
  detect-multiplier 3
 exit
exit
router bgp 65002
 bgp router-id 10.22.0.1
 no bgp ebgp-requires-policy
 timers bgp 30 90
CONF
    for pair in "10.11.0.1 10.22.0.1" "2001:db8:11::1 2001:db8:22::1"; do
      read -r a l <<<"$pair"
      printf ' neighbor %s %s\n' "$a" "remote-as 65001" "$a" "ebgp-multihop 2" "$a" "update-source $l" \
        "$a" "timers connect 5" "$a" "bfd profile fast"
    done
    printf ' address-family ipv4 unicast\n  network 10.22.5.1/32\n exit-address-family\n'
  } >"$CASE_DIR/frr/frr.conf"
else
  {
    cat <<CONF
log "$CASE_DIR/bird.log" all;
router id 10.22.0.1;
timeformat protocol iso long ms;
protocol device {}
protocol direct { ipv4; interface "lo"; }
protocol bfd { multihop { min rx interval 300 ms; min tx interval 300 ms; multiplier 3; }; }
CONF
    for pair in "4 10.11.0.1 10.22.0.1" "6 2001:db8:11::1 2001:db8:22::1"; do
      read -r f a l <<<"$pair"
      cat <<CONF
protocol bgp dut$f {
  local $l as 65002; neighbor $a as 65001; multihop 2;
  hold time 90; connect retry time 5; error wait time 5, 10; bfd on;
  ipv4 { import none; export where net = 10.22.5.1/32; };
}
CONF
    done
  } >"$CASE_DIR/bird.conf"
fi

# --- topology --------------------------------------------------------------------
interop_netns PEER_PID
interop_netns R1_PID
interop_netns R2_PID
in_r1() { nsenter -t "$R1_PID" -n -- "$@"; }
in_r2() { nsenter -t "$R2_PID" -n -- "$@"; }
ip link add wren0 type veth peer name w netns "$R1_PID"
ip link add wren1 type veth peer name w netns "$R2_PID"
in_peer ip link add peer0 type veth peer name p netns "$R1_PID"
in_peer ip link add peer1 type veth peer name p netns "$R2_PID"
addresses() {  # <run in> <interface> <subnet> <host>
  "$1" ip addr add "10.0.$3.$4/24" dev "$2"
  "$1" ip -6 addr add "2001:db8:$3::$4/64" dev "$2" nodad
  "$1" ip link set "$2" up
}
here() { "$@"; }
addresses here wren0 1 1; addresses in_r1 w 1 2; addresses in_r1 p 2 2; addresses in_peer peer0 2 1
addresses here wren1 3 1; addresses in_r2 w 3 2; addresses in_r2 p 4 2; addresses in_peer peer1 4 1
in_peer ip link set lo up
for a in 10.11.0.1/32 10.11.5.1/32 2001:db8:11::1/128; do ip addr add "$a" dev lo; done
for a in 10.22.0.1/32 10.22.5.1/32 2001:db8:22::1/128; do in_peer ip addr add "$a" dev lo; done
routes() {  # <run in> <10.x of the destination> <subnet of the link> <host of the next hop>
  "$1" ip route replace "10.$2.0.0/16" via "10.0.$3.$4"
  "$1" ip -6 route replace "2001:db8:$2::/48" via "2001:db8:$3::$4"
}
for r in in_r1:1:2 in_r2:3:4; do
  IFS=: read -r in w p <<<"$r"
  "$in" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  routes "$in" 11 "$w" 1
  routes "$in" 22 "$p" 1
done
wren_via() { if [[ $1 == r1 ]]; then routes here 22 1 2; else routes here 22 3 2; fi; }
peer_via() { if [[ $1 == r1 ]]; then routes in_peer 11 2 2; else routes in_peer 11 4 2; fi; }
wren_via r1; peer_via r1
router_fails() { "$1" nft add table inet interop; "$1" nft add chain inet interop f '{ type filter hook forward priority 0; policy drop; }'; }
router_works() { "$1" nft delete table inet interop; }

# --- what is checked -------------------------------------------------------------
both_multi_up() {
  local o; o="$(wren_cli show bfd)"
  has "$o" '^10\.22\.0\.1 .* Up .* multi' && has "$o" '^2001:db8:22::1 .* Up .* multi' || return 1
  if [[ "$PEER" == frr ]]; then [[ "$(vtysh -c 'show bfd peers' | grep -c 'Status: up')" == 2 ]]
  else [[ "$(birdc show bfd sessions | grep -cE ' Up ')" == 2 ]]; fi
}
bgp_up() { [[ "$(wren_cli show bgp neighbors | grep -c Established)" == 2 ]]; }
bgp_down() { not out_has Established wren_cli show bgp neighbors; }
bfd_none_up() { not out_has ' Up ' wren_cli show bfd; }
has_route() { out_has '10\.22\.5\.1/32' wren_cli show bgp; }
answers() { ping_from 10.11.0.1 10.22.0.1 && ping_from 2001:db8:11::1 2001:db8:22::1; }
# What changes on either end when a session leaves Up: Wren's log, FRR's counters, and
# whether BIRD has had the session in its state since before START. (BIRD works that
# time out for each query, so it can differ by a millisecond.)
transitions() {
  { grep -h 'BFD session state change\|BFD detection time expired' "$CASE_DIR/wren.log"
    if [[ "$PEER" == frr ]]; then vtysh -c 'show bfd peers counters' | grep -iE 'session (up|down) events'
    else birdc show bfd sessions | awk -v start="$START" '/ (Up|Down|Init) /{print $1, $3, ($4 " " $5 > start ? "since " $4 " " $5 : "unchanged")}' | sort; fi; } | tee -a "$CASE_DIR/transitions.txt"
  echo "--" >>"$CASE_DIR/transitions.txt"
}
holds() {  # <the state before>
  sleep 4
  both_multi_up && bgp_up && has_route && answers && [[ "$(transitions)" == "$1" ]]
}
save() { wren_cli show bfd >"$CASE_DIR/$1-wren-show-bfd.txt"; if [[ "$PEER" == frr ]]; then vtysh -c 'show bfd peers'; else birdc show bfd sessions; fi >"$CASE_DIR/$1-peer-show-bfd.txt"; }
packets() { tcpdump_read "udp and dst port $1 and src host $2" | wc -l; }
tcpdump_read() { "${WREN_INTEROP_TCPDUMP:-tcpdump}" -nr "$CASE_DIR/capture.pcap" "$1" 2>/dev/null || true; }

if [[ "$PEER" == frr ]]; then frr_start bfdd bgpd; else bird_start; fi
pcap_start
wren_start
# FRR replaces its BFD session once when BGP comes up, so let that pass.
settled() { both_multi_up && bgp_up && has_route && sleep 5 && both_multi_up && bgp_up; }
require_within 40 up "BGP and multihop BFD are up over R1, for IPv4 and IPv6" settled
save up

START="$(date '+%F %T.%3N')"
before="$(transitions)"
wren_via r2; peer_via r2
check both-r2 "both ends change to R2: every session stays Up" holds "$before"
wren_via r1
check split "only Wren goes back to R1: every session stays Up" holds "$before"
router_fails in_r1
sleep 0.4
wren_via r2
check fail-r1 "R1 fails, Wren's route changes after 0.4 s: every session stays Up" holds "$before"
save rerouted

t0=$(date +%s%3N)
router_fails in_r2
check_within 4 cut-bfd "R2 fails as well: no BFD session is Up" bfd_none_up
check_within 2 cut-bgp "R2 fails as well: BGP is down, long before its hold time" bgp_down
echo "cut_ms=$(( $(date +%s%3N) - t0 )) (detection time 900 ms, BGP hold time 90000 ms)" | tee "$CASE_DIR/timing.txt"
check_within 2 cut-rib "R2 fails as well: 10.22.5.1/32 left the RIB" not has_route
router_works in_r1; router_works in_r2
check_within 40 back "both routers work again: BGP and BFD are up" settled
save back

pcap_stop
for a in 10.11.0.1 10.22.0.1 2001:db8:11::1 2001:db8:22::1; do
  check "port-$a" "multihop packets from $a go to port 4784" test "$(packets 4784 "$a")" -gt 0
  check "port-not-$a" "no packet from $a goes to port 3784" test "$(packets 3784 "$a")" -eq 0
done
interop_finish
