# shellcheck shell=bash
# IS-IS (level 2, point-to-point) for isis and isis-v6, on top of igp.sh.

wren_conf() {  # [static prefixes to redistribute...]
  cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
$(wren_statics "$@")
[isis]
enabled = true
interfaces = ["$WREN_IF", "dum0"]
system-id = "0000.0000.0001"
area = "49.0000"
level = "l2"
network-type = "point-to-point"
hello-interval = 3
redistribute = ["static"]
CONF
}
peer_conf() {
  cat >"$CASE_DIR/frr/frr.conf" <<CONF
frr defaults traditional
hostname peer
$(frr_statics)
interface $PEER_IF
 ip router isis dut
 ipv6 router isis dut
 isis network point-to-point
 isis hello-interval 3
exit
interface dum0
 ip router isis dut
 ipv6 router isis dut
 isis passive
exit
router isis dut
 net 49.0000.0000.0000.0002.00
 is-type level-2-only
 metric-style wide
 redistribute ipv4 static level-2
 redistribute ipv6 static level-2
exit
CONF
}

isis_start() {
  igp_topology
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  peer_conf
  igp_peer_start
  pcap_start
  wren_start
}
