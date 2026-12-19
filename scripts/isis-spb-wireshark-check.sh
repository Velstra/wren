#!/usr/bin/env bash
# Foreign check of the RFC 6329 SPB (IEEE 802.1aq) IS-IS codec: Wireshark's
# dissector, not wren's own decoder, reads what wren encodes.
#
# A codec whose encoder and decoder agree on a wrong layout passes every
# round-trip test, so this one asks an independent implementation. The example
# `crates/wren-isis/examples/spb_pcap.rs` writes an SPB point-to-point IIH and an
# SPB LSP into a pcap; tshark dissects it and every SPB field must come out as
# the example set it:
#
#   IIH  NLPID 0xC1; MT-Port-Cap (143) MT ID; SPB-MCID and Aux MCID bytes;
#        SPB-Digest V/A/D and digest; SPB-B-VID ECT-ALGORITHM, Base VID, U, M
#   LSP  NLPID 0xC1; MT-Capability (144) MT ID and overload bit; SPB-Inst CIST
#        root, external root path cost, bridge priority, V, SPSourceID, number
#        of trees and per tree U/M/A, ECT-ALGORITHM, Base VID, SPVID; SPBM-SI
#        B-MAC, Base VID, per I-SID T/R and I-SID; SPBV-ADDR SR, SPVID, T/R,
#        MAC; SPB-I-OALG algorithm; SPB-Metric (in TLV 22 and in TLV 222)
#        metric, number of ports, port id; TLV 222 MT ID; LSP checksum good
#   both no expert-info or malformed-packet item anywhere
#
# Needs tshark (Wireshark 4.x field names). Without it the check is skipped,
# not passed.
#
# Usage:  bash scripts/isis-spb-wireshark-check.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"

if ! command -v tshark >/dev/null; then
  echo "SKIP: tshark not installed"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PCAP="$TMP/spb.pcap"
cargo run -q --manifest-path "$REPO/Cargo.toml" -p wren-isis --example spb_pcap -- "$PCAP"

fails=0
checks=0

# check FRAME FIELD EXPECTED — every occurrence of FIELD in FRAME, comma-joined.
check() {
  local frame="$1" field="$2" want="$3" got
  got="$(tshark -r "$PCAP" -Y "frame.number == $frame" -T fields \
    -E occurrence=a -E aggregator=, -e "$field")"
  checks=$((checks + 1))
  if [[ "$got" == "$want" ]]; then
    printf 'ok    %-58s %s\n' "$frame:$field" "$got"
  else
    printf 'FAIL  %-58s got %q, want %q\n' "$frame:$field" "$got" "$want"
    fails=$((fails + 1))
  fi
}

MCID_HEAD="007370622d726567696f6e000000000000000000000000000000000000000000000001"
A5x32="$(printf 'a5%.0s' {1..32})"

# Frame 1: the point-to-point IIH.
check 1 isis.hello.clv_nlpid.nlpid 0xc1
check 1 isis.hello.clv_mt 0x0000
check 1 isis.hello.mtid 0
check 1 isis.hello.mcid "${MCID_HEAD}$(printf '11%.0s' {1..16})"
check 1 isis.hello.aux_mcid "${MCID_HEAD}$(printf '22%.0s' {1..16})"
check 1 isis.hello.digest.v 1
check 1 isis.hello.digest.a 2
check 1 isis.hello.digest.d 1
check 1 isis.hello.digest "$A5x32"
check 1 isis.hello.ect "00-80-c2-01,00-80-c2-02"
check 1 isis.hello.bvid "0x0fd3,0x0fd4"
check 1 isis.hello.bvid.u "0x0001,0x0000"
check 1 isis.hello.bvid.m "0x0001,0x0001"

# Frame 2: the LSP.
check 2 isis.lsp.checksum.status 1
check 2 isis.lsp.clv_nlpid.nlpid 0xc1
check 2 isis.lsp.mt_cap.mtid 0
# The LSP header's OL bit (clear), then MT-Capability's O bit (set).
check 2 isis.lsp.overload "False,True"
check 2 isis.lsp.mt_cap_spb_instance.cist_root_identifier 80-00-02-00-5e-00-00-09
check 2 isis.lsp.mt_cap_spb_instance.cist_external_root_path_cost 0x00000014
check 2 isis.lsp.mt_cap_spb_instance.bridge_priority 0x1000
check 2 isis.lsp.mt_cap_spb_instance.v True
check 2 isis.lsp.mt_cap.spsourceid 0x00012345
check 2 isis.lsp.mt_cap_spb_instance.number_of_trees 0x0002
check 2 isis.lsp.mt_cap_spb_instance.vlanid_tuple.u "True,False"
check 2 isis.lsp.mt_cap_spb_instance.vlanid_tuple.m "True,False"
check 2 isis.lsp.mt_cap_spb_instance.vlanid_tuple.a "False,True"
# 00-80-C2-01 and 00-80-C2-02, printed in decimal.
check 2 isis.lsp.mt_cap_spb_instance.vlanid_tuple.ect "8438273,8438274"
check 2 isis.lsp.mt_cap_spb_instance.vlanid_tuple.basevid "4051,100"
check 2 isis.lsp.mt_cap_spb_instance.vlanid_tuple.spvid "0,101"
check 2 isis.lsp.mt_cap_spbm_service_identifier.b_mac 02:00:5e:00:00:01
check 2 isis.lsp.mt_cap_spbm_service_identifier.base_vid 0x0fd3
check 2 isis.lsp.mt_cap_spbm_service_identifier.t "True,False"
check 2 isis.lsp.mt_cap_spbm_service_identifier.r "True,True"
check 2 isis.lsp.mt_cap_spbm_service_identifier.i_sid "0x002710,0xabcdef"
check 2 isis.lsp.spb.sr_bit 1
check 2 isis.lsp.spb.spvid 0x0065
check 2 isis.lsp.spb.mac_address.t True
check 2 isis.lsp.spb.mac_address.r False
check 2 isis.lsp.spb.mac_address 01:00:5e:00:00:01
# 00-80-C2-11, printed in decimal.
check 2 isis.lsp.mt_cap_spb_opaque.algorithm 8438289
# TLV 22 first, then TLV 222.
check 2 isis.lsp.spb.link_metric "0x000014,0x00001e"
check 2 isis.lsp.spb.port_count "1,1"
check 2 isis.lsp.spb.port_id "0x8001,0x8002"
check 2 isis.lsp.mtid 4000

for frame in 1 2; do
  check "$frame" _ws.expert ""
  check "$frame" _ws.malformed ""
done

echo "$((checks - fails))/$checks fields as wren meant them ($(tshark --version | head -1))"
if ((fails > 0)); then
  echo "isis-spb-wireshark-check: $fails mismatch(es)"
  exit 1
fi
echo "isis-spb-wireshark-check: OK"
