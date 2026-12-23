#!/usr/bin/env bash
# Interop case: BFD (RFC 5880/5881) driving BGP (RFC 5882) against an independent
# peer's BFD implementation (FRR bfdd, BIRD's bfd protocol).
#
#   Wren  AS 65001  wren0 10.0.0.1/24   lo 10.11.0.1
#   peer  AS 65002  peer0 10.0.0.2/24   lo 10.22.0.1
#
# One IPv4 eBGP session with BFD on both ends at 200 ms x 3 and a deliberately
# long BGP hold time (90 s), so a fast teardown can only come from BFD.
#
#   1. up:      BGP Established, BFD Up on both ends, the peer's loopback in
#               Wren's FIB, and a ping across.
#   2. down:    the peer's BFD packets are dropped at its egress (nftables, or tc
#               if nft is unavailable) — BGP's TCP session is untouched. Wren's BFD
#               must go Down, Wren must tear BGP down within seconds, and the
#               peer's route must leave Wren's FIB. BIRD must accept the Down that
#               Wren sends.
#   3. recover: the drop is removed; BFD comes back Up, BGP re-establishes, and
#               the route and the ping return.
#   4. flap:    the peer's link goes down and up five times. Every session that comes
#               back must stay Up. FRR advertises its fast timers in a Poll
#               Sequence as it goes Up, but sends once a second until it has the
#               Final: a late Final costs the session as soon as it is Up.
#
# Usage: bash scripts/interop/bfd.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main bfd "$@"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"
[bfd]
min-tx      = 200
min-rx      = 200
detect-mult = 3
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 90
network             = ["10.11.0.1/32"]
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
bfd       = true
EOF

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip addr add 10.11.0.1/32 dev lo
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip addr add 10.22.0.1/32 dev lo

if [[ "$PEER" == frr ]]; then
  cat >"$CASE_DIR/frr/frr.conf" <<EOF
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
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 timers bgp 30 90
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 timers connect 5
 neighbor 10.0.0.1 bfd profile fast
 address-family ipv4 unicast
  network 10.22.0.1/32
 exit-address-family
EOF
  frr_start bfdd bgpd
else
  cat >"$CASE_DIR/bird.conf" <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.0.0.2;
protocol device {}
protocol direct { ipv4; interface "lo"; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol bfd {
  interface "$PEER_IF" { min rx interval 200 ms; min tx interval 200 ms; multiplier 3; };
}
protocol bgp wren4 {
  local 10.0.0.2 as 65002;
  neighbor 10.0.0.1 as 65001;
  hold time 90;
  connect retry time 5;
  error wait time 5, 10;
  bfd on;
  ipv4 { import all; export where source = RTS_DEVICE; };
}
EOF
  bird_start
fi

bfd_up_wren() { wren_cli show bfd | grep -Eq '10\.0\.0\.2 +Up'; }
bgp_up_wren() { wren_cli show bgp neighbors | grep -q '10.0.0.2 AS 65002 Established'; }
bfd_up_peer() {
  if [[ "$PEER" == frr ]]; then
    vtysh -c "show bfd peer 10.0.0.1" | grep -q 'Status: up'
  else
    birdc show bfd sessions | grep -Eq '10\.0\.0\.1 +.*Up'
  fi
}
route_in_fib() { ip -4 route show 10.22.0.1 | grep -q "proto bgp"; }

# Drop BFD control packets (UDP 3784) leaving the peer, and only those.
block_bfd() {
  if in_peer nft add table inet interop 2>/dev/null; then
    in_peer nft add chain inet interop out '{ type filter hook output priority 0; }'
    in_peer nft add rule inet interop out udp dport 3784 drop
    BFD_BLOCK=nft
  else
    in_peer tc qdisc add dev "$PEER_IF" clsact
    in_peer tc filter add dev "$PEER_IF" egress protocol ip flower ip_proto udp dst_port 3784 action drop
    BFD_BLOCK=tc
  fi
  echo "BFD blocked at the peer's egress with $BFD_BLOCK" >>"$CASE_DIR/bfd-block.txt"
}
unblock_bfd() {
  if [[ "${BFD_BLOCK:-}" == nft ]]; then
    in_peer nft delete table inet interop
  else
    in_peer tc qdisc del dev "$PEER_IF" clsact
  fi
}

pcap_start
wren_start

# --- 1. up ---------------------------------------------------------------------
check_within 30 up-bgp "Wren: BGP Established" bgp_up_wren
check_within 15 up-bfd "Wren: BFD session to 10.0.0.2 Up" bfd_up_wren
check_within 10 up-bfd-peer "peer: BFD session to 10.0.0.1 Up" bfd_up_peer
check_within 10 up-fib "Wren FIB: 10.22.0.1 proto bgp" route_in_fib
check_within 10 up-fwd "forwarding: ping 10.11.0.1 -> 10.22.0.1" ping_from 10.11.0.1 10.22.0.1
snapshot up
wren_cli show bfd >"$CASE_DIR/snap-up/wren-show-bfd.txt"

# --- 2. the peer's BFD goes silent -----------------------------------------------
block_bfd
t0=$(date +%s%3N)
wait_until 5 "Wren BFD leaves Up" bash -c '! "$0" --socket "$1" show bfd | grep -Eq "10\.0\.0\.2 +Up"' "$WREN" "$WREN_SOCK" || true
t_bfd=$(( $(date +%s%3N) - t0 ))
wait_until 5 "Wren tears BGP down" bash -c '! "$0" --socket "$1" show bgp neighbors | grep -q "10.0.0.2 AS 65002 Established"' "$WREN" "$WREN_SOCK" || true
t_bgp=$(( $(date +%s%3N) - t0 ))
echo "bfd_down_ms=$t_bfd bgp_down_ms=$t_bgp (BGP hold time 90000 ms)" | tee "$CASE_DIR/timing.txt"
check down-bfd "Wren: BFD left Up within 3 s of the peer going silent (${t_bfd} ms)" test "$t_bfd" -lt 3000
check down-bgp "Wren: BGP torn down by BFD within 4 s, not the 90 s hold timer (${t_bgp} ms)" test "$t_bgp" -lt 4000
check_within 5 down-fib "Wren FIB: 10.22.0.1 withdrawn" bash -c '! ip -4 route show 10.22.0.1 | grep -q .'
check down-fwd "forwarding: 10.22.0.1 unreachable from Wren" \
  bash -c '! ping -c 1 -W 1 -I 10.11.0.1 10.22.0.1 >/dev/null 2>&1'
if [[ "$PEER" == bird ]]; then
  # BIRD takes a Down for a session that is Up only from the discriminator it knows.
  check down-told "peer: BIRD took the Down that Wren sent" \
    bash -c '! grep -q "mismatched remote id" "$0"' "$CASE_DIR/bird.log"
fi
snapshot down
wren_cli show bfd >"$CASE_DIR/snap-down/wren-show-bfd.txt"

# --- 3. recovery -----------------------------------------------------------------
unblock_bfd
check_within 30 rec-bfd "recovery: Wren BFD Up again" bfd_up_wren
check_within 30 rec-bgp "recovery: BGP re-established" bgp_up_wren
check_within 10 rec-fib "recovery: 10.22.0.1 back in Wren's FIB" route_in_fib
check_within 10 rec-fwd "recovery: ping 10.11.0.1 -> 10.22.0.1" ping_from 10.11.0.1 10.22.0.1
snapshot recovered
wren_cli show bfd >"$CASE_DIR/snap-recovered/wren-show-bfd.txt"
if [[ "$PEER" == frr ]]; then
  vtysh -c "show bfd peers" >"$CASE_DIR/snap-recovered/vtysh-show-bfd-peers.txt"
else
  birdc show bfd sessions >"$CASE_DIR/snap-recovered/birdc-show-bfd-sessions.txt"
fi

# --- 4. link flaps ---------------------------------------------------------------
# Every way down counts: Wren's own detection time, and a Down the peer signals.
bfd_downs() {
  grep -cE 'BFD detection time expired|BFD session state change.*"Down"[^"]*$' "$CASE_DIR/wren.log" || true
}
FLAPS=5 held=0
for i in $(seq "$FLAPS"); do
  in_peer ip link set "$PEER_IF" down
  sleep 2 # well past the detection time: this expiry is the real one
  before=$(bfd_downs)
  in_peer ip link set "$PEER_IF" up
  if wait_until 30 "flap $i: Wren BFD Up" bfd_up_wren; then
    sleep 4
    [[ "$(bfd_downs)" == "$before" ]] && bfd_up_wren && held=$((held + 1))
  fi
done
echo "flaps=$FLAPS held=$held" | tee -a "$CASE_DIR/timing.txt"
check flap-bfd "flap: BFD stayed Up after each of $FLAPS link flaps ($held)" test "$held" -eq "$FLAPS"
check_within 30 flap-bgp "flap: BGP re-established" bgp_up_wren
interop_finish
