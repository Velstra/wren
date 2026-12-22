# shellcheck shell=bash
# Configuration files for the RIP cases, on top of igp.sh.

wren_conf() {  # [static prefixes to redistribute...]
  cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
$(wren_statics "$@")
$(wren_bfd)
[$IGP]
enabled = true
$(wren_bfd_on)
interfaces = ["$WREN_IF", "dum0"${WREN_LINK2:+, \"wren1\"}]
redistribute = ["static"]
CONF
}

peer_conf() {
  if [[ "$PEER" == frr ]]; then
    {
      printf 'frr defaults traditional\nhostname peer\n'
      frr_statics
      frr_bfd
      if (( IGP_BFD )); then printf 'interface %s\n ip rip bfd\n ip rip bfd profile fast\nexit\n' "$PEER_IF"; fi
      if [[ "$IGP" == rip ]]; then printf 'router rip\n version 2\n'; else printf 'router ripng\n'; fi
      printf ' network %s\n network dum0\n redistribute static\nexit\n' "$PEER_IF"
    } >"$CASE_DIR/frr/frr.conf"
  else
    local ng="" chan=ipv4
    if [[ "$IGP" == ripng ]]; then ng=ng chan=ipv6; fi
    {
      bird_base
      bird_bfd
      cat <<CONF
protocol rip $ng dut {
  $chan { import all; export where source ~ [ RTS_STATIC, RTS_DEVICE, RTS_RIP ]; };
  interface "$PEER_IF" { mode multicast; $( (( IGP_BFD )) && echo "bfd on;") };
}
CONF
    } >"$CASE_DIR/bird.conf"
  fi
}

rip_start() {
  igp_topology
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  peer_conf
  igp_peer_start
  pcap_start
  wren_start
}
