#!/usr/bin/env bash
# Shortest Path Bridging (IEEE 802.1aq, RFC 6329) end to end: four wren bridges
# in a square, SPBM on two B-VIDs with different ECT algorithms, SPBV on one
# Base VID. A fifth bridge e hangs off a, a sixth bridge f off c.
#
#   e
#   | ea
#   | ae     ab   ba
#   +---- a ---------- b     system-ids 0200.5e00.000{1,2,3,4,5,6}
#      ad |            | bc  every link metric 10
#      da |            | cb
#         d ---------- c     B-VID 4051  SPBM  ECT 1 (00-80-C2-01, low PATH ID)
#             dc   cd |      B-VID 4052  SPBM  ECT 2 (00-80-C2-02, high PATH ID)
#                  cf |      VID 100     SPBV  ECT 1, SPVIDs 101..106
#                  fc |      spvid-pool 101-110, MCID name/revision default
#                     f
#
# Every PDU carries HMAC-SHA-256 authentication (RFC 5310). Bridge e
# (scripts/spb-smoke/e.toml) has the wrong key. Bridge f
# (scripts/spb-smoke/f.toml) runs B-VID 4052 under ECT 3, which the region
# uses under ECT 2.
#
# The configurations are scripts/spb-smoke/{a,b,c,d}.toml (I-SID 10000 on 4051:
# a T/R, c T/R, d R; I-SID 20000 on 4052: a T/R, b T, d R; an SPBV group a→c
# and a unicast MAC behind c). What the script proves:
#
#  1. All eight point-to-point SPB adjacencies of the square come up
#     (three-way handshake, NLPID 0xC1) and are SPB operationally up (same
#     MCID, Base VIDs in use assigned alike; IEEE 802.1Q §28.2).
#  1b. The adjacency c-f comes up too, but the link is SPB operationally down
#     on both ends (§28.2 d: B-VID 4052 is in use and the ECT algorithms
#     differ): c and f advertise it with SPB-Metric 2^24-1 and every FDB below
#     is the one computed without f.
#  1c. On every port of the square the agreement protocol (IEEE 802.1Q
#     §13.17) declares a topology match, and nothing stays withheld: the
#     Agreement Digest (§28.4) is Format 0, convention loop-free-both, 10
#     edges (the 8 of the square and c-f advertised both ways).
#  2. Port ae is missing when a starts; a runs on without it and opens it once
#     the link exists. Bridge e there, with the wrong key, never gets an
#     adjacency: both ends refuse its PDUs as failing authentication. When the
#     link is deleted and created again, a reopens the port.
#  3. Each bridge's `show spb fdb` equals scripts/spb-smoke/expected-fdb.txt,
#     which `cargo test -p wren-daemon spb::smoke` derives offline from the
#     same configuration files with wren-spb. Opposite corners have two
#     equal-cost paths: a→c takes b on B-VID 4051 and d on 4052, b→d takes a
#     on 4051 and c on 4052. Bridge d has sp-source-id = "auto": it starts
#     after a, b, c and f have flooded their LSPs, allocates once it holds them
#     (IEEE 802.1Q §27.10), and must show the value computed offline; until
#     then the others leave it out of their SPF, so the expectation is met
#     only after the allocation.
#  4. `monitor spb` on a sends the snapshot (equal to the expectation), then,
#     when link b-c goes down, moves a→c on B-VID 4051 to port ad, and moves it
#     back to ab when the link returns (twice); afterwards every FDB is the
#     expected one again and no port stopped receiving. `monitor spb` on b
#     shows the agreement at work: when b-c returns, a's I-SID 10000 tree is
#     first published at b with no replicate-to port (b waits for c to agree
#     on the new topology), then with port bc.
#  5. Wireshark's dissector reads the Hellos and LSPs captured on a's port ab
#     as configured (NLPID 0xC1, B-VIDs and ECT algorithms with their
#     Use-Flags, SPSourceID and its V bit (clear on a, set on d's flooded
#     LSP), I-SIDs with T/R, SPB-Metric and port IDs, SPVIDs) with no
#     expert-info or malformed item; the Hellos carry the MCID of the
#     fixtures' VID allocation (IEEE 802.1Q §13.8, the digest computed
#     offline) as MCID and Aux MCID; every Hello carries the SPB-Digest
#     sub-TLV, the last ones in both directions a's Agreement Digest with V set
#     and each end acknowledging the other's Agreement Number; c's LSP,
#     flooded to a, advertises the link to f with SPB-Metric 0xffffff. Skipped
#     (not passed) without tshark and tcpdump.
#
# Rootless: everything runs inside throwaway user+network namespaces
# (`smoke_ns`); the host's interfaces are never touched.
#
# Usage:  bash scripts/spb-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"
FIX="$REPO/scripts/spb-smoke"

# Always build (incremental, quick when nothing changed): a stale binary left
# by an older checkout would smoke the wrong code.
echo "building wren (debug) ..."
(cd "$REPO" && cargo build -p wren-daemon)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

TSHARK=0
if command -v tshark >/dev/null && command -v tcpdump >/dev/null; then
  TSHARK=1
fi

export WREN WORK FIX TSHARK
smoke_ns --timeout 300 bash -c '
  set -euo pipefail
  ip link set lo up
  declare -A PID
  for n in b c d e f; do
    setsid unshare -n -- sleep 600 &
    PID[$n]=$!
  done
  sleep 0.3
  # on NODE CMD... — run CMD in NODE`s network namespace (a is this one).
  on() {
    local n="$1"; shift
    if [[ "$n" == a ]]; then "$@"; else nsenter -t "${PID[$n]}" -n "$@"; fi
  }
  # link X Y — a veth "xy" in X and "yx" in Y.
  link() {
    # "dev"/"name" spelled out: a bare "ad" is read as the "address" keyword.
    ip link add name "$1$2" type veth peer name "$2$1"
    [[ "$1" == a ]] || ip link set dev "$1$2" netns "${PID[$1]}"
    [[ "$2" == a ]] || ip link set dev "$2$1" netns "${PID[$2]}"
    on "$1" ip link set dev "$1$2" up
    on "$2" ip link set dev "$2$1" up
  }
  for n in b c d e f; do on $n ip link set lo up; done
  link a b; link b c; link c d; link d a; link c f

  if [[ $TSHARK == 1 ]]; then
    tcpdump -i ab -U -Z root -w "$WORK/ab.pcap" >"$WORK/tcpdump.log" 2>&1 &
    sleep 1
  fi
  start() { on "$1" "$WREN" --config "$FIX/$1.toml" --socket "$WORK/$1.sock" >"$WORK/$1.log" 2>&1 & }
  for n in a b c f; do start $n; done

  ok=1
  fail() { echo "FAIL: $*"; ok=0; }
  show() { on "$1" "$WREN" --socket "$WORK/$1.sock" show spb "${@:2}" 2>&1; }
  expected() { sed -n "/^## $1\$/,/^## /p" "$FIX/expected-fdb.txt" | grep -v "^## "; }
  # wait_for SECONDS CMD... — poll CMD once a second until it succeeds.
  wait_for() {
    local limit="$1"; shift
    for _ in $(seq "$limit"); do "$@" && return 0; sleep 1; done
    return 1
  }
  # The two ports of each bridge in the square: adjacency up, link in SPB use.
  SQUARE="a:ab a:ad b:ba b:bc c:cb c:cd d:dc d:da"
  all_up() {
    local np
    for np in $SQUARE; do
      show "${np%%:*}" adjacency | grep "^${np#*:} " | grep " state Up " | grep -q " spb-oper up" \
        || return 1
    done
  }
  fdb_is_expected() { [[ "$(show "$1" fdb)" == "$(expected "$1")" ]]; }
  all_expected() { for n in a b c d; do fdb_is_expected $n || return 1; done; }

  # d starts once a and c, its neighbours, hold the LSPs of a, b, c and f,
  # so that the SPSourceID it allocates is the one computed offline (with 1,
  # 2, 3 and 6 taken) rather than depending on which LSPs reached it first.
  others_flooded() {
    local db
    for n in a c; do
      db="$(show $n database)"
      for s in 1 2 3 6; do grep -q "0200.5e00.000$s" <<<"$db" || return 1; done
    done
  }
  wait_for 30 others_flooded || fail "a and c did not learn the LSPs of a, b, c and f"
  start d

  # 1. Adjacencies.
  wait_for 30 all_up || fail "not every SPB adjacency came up"
  for n in a b c d f; do echo "=== $n: show spb adjacency ==="; show $n adjacency; done

  # 1b. f: adjacency up, link SPB operationally down on both ends.
  cf_down() {
    show c adjacency | grep "^cf " | grep " state Up " \
      | grep -q "spb-oper down \"Base VID 4052 differs with a Use-Flag set: ours 4052/02/m U, theirs 4052/03/m\"" \
      && show f adjacency | grep "^fc " | grep " state Up " \
      | grep -q "spb-oper down \"Base VID 4052 differs with a Use-Flag set: ours 4052/03/m, theirs 4052/02/m U\""
  }
  if wait_for 30 cf_down; then
    echo "ok    c-f: adjacency up, link SPB operationally down on both ends (ECT of B-VID 4052)"
  else
    fail "c-f: not adjacency-up with the link SPB operationally down"
    show c adjacency; show f adjacency
  fi
  # 1c. The agreement on every port of the square.
  agreed() {
    local np
    for np in $SQUARE; do
      show "${np%%:*}" adjacency | grep "^${np#*:} " | grep -q " digest same match yes " || return 1
    done
    for n in a b c d; do show $n | grep -q "agreement convention loop-free-both .* withheld 0$" || return 1; done
  }
  if wait_for 30 agreed; then
    echo "ok    every port of the square agreed on the topology; nothing withheld"
  else
    fail "the square did not reach agreement on every port"
    for n in a b c d; do show $n adjacency; show $n | grep agreement; done
  fi
  if show a | grep -q "agreement convention loop-free-both digest 0020000a0000000000000000[0-9a-f]\{40\} edges 10 "; then
    echo "ok    a: Agreement Digest format 0, convention 2, 10 edges"
  else
    fail "a: unexpected Agreement Digest: $(show a | grep agreement)"
  fi
  show c | grep -q "spb-oper-up 2 of 3 adjacencies" \
    && echo "ok    c: show spb counts 2 of 3 adjacencies in SPB use" \
    || fail "c: show spb does not count 2 of 3 adjacencies in SPB use"

  # 2. The missing port, and a neighbour with the wrong key.
  grep "SPB port not available; retrying" "$WORK/a.log" | sed "s/\x1b\[[0-9;]*m//g" \
    | grep -q "interface=ae" \
    && echo "ok    a: port ae missing at start, the other ports run, ae is retried" \
    || fail "a: no retry notice for the missing port ae"
  link a e
  on e "$WREN" --config "$FIX/e.toml" --socket "$WORK/e.sock" >"$WORK/e.log" 2>&1 &
  ae_line() { show a adjacency | grep "^ae "; }
  ae_refused() { ae_line | grep -q "refused \"authentication failed\""; }
  if wait_for 30 ae_refused; then
    echo "ok    a: port ae opened after it appeared; e (wrong key) refused: authentication failed"
  else
    fail "a: port ae did not open, or e was not refused for authentication"
  fi
  sleep 5
  if ae_line | grep -q " state Up " || show e adjacency | grep -q " state Up "; then
    fail "an adjacency with the wrong-key bridge e came up"
  else
    echo "ok    a-e: no adjacency with the wrong key ($(ae_line))"
  fi
  show e adjacency | grep -q "refused \"authentication failed\"" \
    && echo "ok    e: refuses a for authentication too" \
    || fail "e: does not refuse a for authentication"
  # The link is deleted and created again: a new interface under the old
  # name. a must notice, reopen the port and hear e on the new socket.
  ip link del dev ae
  link a e
  reopened() {
    [[ "$(sed "s/\x1b\[[0-9;]*m//g" "$WORK/a.log" | grep "SPB listening" | grep -c "interface=ae")" -ge 2 ]]
  }
  if wait_for 20 reopened && wait_for 20 ae_refused; then
    echo "ok    a: port ae reopened after its interface was replaced, and hears e again"
  else
    fail "a: port ae was not reopened after its interface was replaced"
  fi

  # 3. FDB against the offline computation.
  wait_for 20 all_expected || true
  for n in a b c d; do
    if fdb_is_expected $n; then
      echo "ok    $n: show spb fdb equals the offline expectation ($(expected $n | wc -l) entries)"
    else
      fail "$n: show spb fdb differs from the offline expectation"
      diff <(expected $n) <(show $n fdb) || true
    fi
  done
  # d allocated its SPSourceID: the §27.10 candidate with 1, 2, 3 and 6
  # taken, D_SP_SOURCE_ID in crates/wren-daemon/src/spb/smoke_tests.rs.
  want_d_src="sp-source-id 0x02183 (auto)"
  if show d | head -1 | grep -qF "$want_d_src"; then
    echo "ok    d: $want_d_src"
  else
    fail "d: want $want_d_src, got: $(show d | head -1)"
  fi
  # The equal-cost split, spelled out.
  port_to() { show "$1" fdb unicast | awk -v v="$2" -v m="$3" "\$3==v && \$5==m {print \$7}"; }
  for want in "a 4051 02:00:5e:00:00:03 ab" "a 4052 02:00:5e:00:00:03 ad" \
              "b 4051 02:00:5e:00:00:04 ba" "b 4052 02:00:5e:00:00:04 bc"; do
    set -- $want
    got="$(port_to $1 $2 $3)"
    if [[ "$got" == "$4" ]]; then
      echo "ok    $1: B-VID $2 reaches $3 through port $got"
    else
      fail "$1: B-VID $2 reaches $3 through port \"$got\", want $4"
    fi
  done
  echo "=== a: show spb ==="; show a
  echo "=== a: show spb path 0200.5e00.0003 ==="; show a path 0200.5e00.0003

  # 4. monitor spb: snapshot, then the diffs of a link failure and repair.
  on a "$WREN" --socket "$WORK/a.sock" monitor spb >"$WORK/mon.out" 2>&1 &
  MON=$!
  on b "$WREN" --socket "$WORK/b.sock" monitor spb >"$WORK/monb.out" 2>&1 &
  MONB=$!
  wait_for 10 grep -q "^% end-of-dump" "$WORK/mon.out" || fail "monitor spb sent no end-of-dump"
  snap_entries="$(sed -n "/^+ spb local /,/^% end-of-dump/p" "$WORK/mon.out" \
    | grep -Ev "^(\+ spb (local|port) |% end-of-dump)" | sed "s/^+ spb //")"
  if [[ "$snap_entries" == "$(expected a)" ]]; then
    echo "ok    a: monitor spb snapshot equals the expectation"
  else
    fail "a: monitor spb snapshot differs"; diff <(expected a) <(echo "$snap_entries") || true
  fi
  grep -q "^+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x00001 mt 0$" "$WORK/mon.out" \
    || fail "snapshot does not start with the local bridge"
  DUMP_LINES="$(wc -l <"$WORK/mon.out")"
  since_dump() { tail -n +"$((DUMP_LINES + 1))" "$WORK/mon.out"; }

  via_d="+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 port ad nexthop 02:00:5e:00:00:04 owner 02:00:5e:00:00:03"
  via_b="+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03"
  tree_a="+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in ba"
  # line_of FILE FROM LINE — the first line number at or after FROM holding LINE.
  line_of() { tail -n +"$2" "$1" | grep -nxF "$3" | head -1 | cut -d: -f1; }
  # Twice: a link going down reports ENETDOWN once on the port`s socket, to
  # the send or the receive side, whichever asks first; a receiver that died
  # on it would leave the port deaf after the first flap.
  for flap in 1 2; do
    MARK="$(wc -l <"$WORK/mon.out")"
    on b ip link set dev bc down
    if wait_for 20 bash -c "tail -n +$((MARK + 1)) \"$WORK/mon.out\" | grep -qxF \"$via_d\""; then
      echo "ok    a: flap $flap: link b-c down moved B-VID 4051 a→c to port ad (monitor spb)"
    else
      fail "a: flap $flap: monitor spb did not move a→c on B-VID 4051 to port ad"
    fi
    MARK="$(wc -l <"$WORK/mon.out")"
    MARKB="$(( $(wc -l <"$WORK/monb.out") + 1 ))"
    on b ip link set dev bc up
    if wait_for 30 bash -c "tail -n +$((MARK + 1)) \"$WORK/mon.out\" | grep -qxF \"$via_b\""; then
      echo "ok    a: flap $flap: link b-c back moved B-VID 4051 a→c back to port ab (monitor spb)"
    else
      fail "a: flap $flap: monitor spb did not move a→c on B-VID 4051 back to port ab"
    fi
    restored() { [[ -n "$(line_of "$WORK/monb.out" "$MARKB" "$tree_a out bc local no")" ]]; }
    if wait_for 30 restored; then
      held="$(line_of "$WORK/monb.out" "$MARKB" "$tree_a out - local no")"
      back="$(line_of "$WORK/monb.out" "$MARKB" "$tree_a out bc local no")"
      if [[ -n "$held" && "$held" -lt "$back" ]]; then
        echo "ok    b: flap $flap: the tree from a held back from bc until c agreed, then restored (monitor spb)"
      else
        fail "b: flap $flap: the tree from a went to bc without first being held back"
        tail -n +"$MARKB" "$WORK/monb.out"
      fi
    else
      fail "b: flap $flap: monitor spb did not restore the tree from a to port bc"
    fi
  done
  echo "=== a: monitor spb after the snapshot ==="; since_dump
  wait_for 30 all_expected && echo "ok    every FDB is the expected one again" \
    || fail "the FDBs did not return to the expectation after the link came back"
  kill $MON $MONB 2>/dev/null || true
  if grep -lE "receive failed|giving up on the interface" "$WORK"/?.log; then
    fail "a receiver stopped (see the logs above)"
  fi

  # 5. Wireshark reads what wren sent.
  if [[ $TSHARK == 1 ]]; then
    sleep 2
    pkill -INT tcpdump || true
    sleep 1
    cp "$WORK/ab.pcap" "$WORK/ab.copy.pcap"
    tf() { tshark -r "$WORK/ab.copy.pcap" -Y "$1" -T fields -E occurrence=a -E aggregator=, -e "$2" 2>/dev/null; }
    # tcheck FILTER FIELD WANT — FIELD of the LAST frame matching FILTER.
    tcheck() {
      local got; got="$(tf "$1" "$2" | tail -1)"
      if [[ "$got" == "$3" ]]; then printf "ok    %-44s %s\n" "$2" "$got"
      else fail "tshark $2 (frames: $1): got \"$got\", want \"$3\""; fi
    }
    # /sys is the host`s here: read the MAC from the namespace itself.
    AMAC="$(ip -br link show dev ab | awk "{print \$3}")"
    A_IIH="isis.hello && eth.src == $AMAC"
    B_IIH="isis.hello && eth.src != $AMAC"
    A_LSP="isis.lsp.lsp_id == 0200.5e00.0001.00-00"
    B_LSP="isis.lsp.lsp_id == 0200.5e00.0002.00-00"
    D_LSP="isis.lsp.lsp_id == 0200.5e00.0004.00-00"
    frames="$(tf isis frame.number | wc -l)"
    echo "=== tshark $(tshark --version | head -1 | awk "{print \$NF}"): $frames IS-IS frames on ab ==="
    [[ $frames -gt 0 ]] || fail "no IS-IS frame captured"
    tcheck "$A_IIH" isis.hello.clv_nlpid.nlpid 0xc1
    tcheck "$A_IIH" isis.hello.ect "00-80-c2-01,00-80-c2-01,00-80-c2-02"
    tcheck "$A_IIH" isis.hello.bvid "0x0064,0x0fd3,0x0fd4"
    tcheck "$B_IIH" isis.hello.bvid "0x0064,0x0fd3,0x0fd4"
    # Every VID is in use somewhere in the region: every Use-Flag is set.
    tcheck "$A_IIH" isis.hello.bvid.u "0x0001,0x0001,0x0001"
    # The MCID (IEEE 802.1Q §13.8): format 0, "IEEE802.1 SPB Default" NUL
    # padded to 32 bytes, revision 0, and the HMAC-MD5 digest of the table
    # 4051,4052 -> 0xFFC, 100 -> 0xFFD, 101-110 -> 0xFFF (computed offline,
    # crates/wren-spb/src/mcid.rs); the same as Aux MCID.
    MCID="00494545453830322e31205350422044656661756c74$(printf "00%.0s" {1..11})0000"
    MCID="${MCID}0060a6c59a9396d70bf88bfd7a2963f4"
    tcheck "$A_IIH" isis.hello.mcid "$MCID"
    tcheck "$A_IIH" isis.hello.aux_mcid "$MCID"
    tcheck "$B_IIH" isis.hello.mcid "$MCID"
    # The SPB-Digest (IEEE 802.1Q §28.12.3) in every Hello; at the end both
    # ends send a`s Agreement Digest with V set, and each one`s D is the
    # other`s A plus one (the agreement acknowledged).
    hellos="$(tf isis.hello frame.number | wc -l)"
    digests="$(tf "isis.hello && isis.hello.digest" frame.number | wc -l)"
    if [[ $hellos -gt 0 && $digests == "$hellos" ]]; then echo "ok    every Hello ($hellos) carries an SPB-Digest"
    else fail "$digests of $hellos Hellos carry an SPB-Digest"; fi
    A_DIGEST="$(show a | grep -o "digest [0-9a-f]\{64\}" | cut -d" " -f2)"
    tcheck "$A_IIH" isis.hello.digest "$A_DIGEST"
    tcheck "$B_IIH" isis.hello.digest "$A_DIGEST"
    tcheck "$A_IIH" isis.hello.digest.v 1
    tcheck "$B_IIH" isis.hello.digest.v 1
    a_an="$(tf "$A_IIH" isis.hello.digest.a | tail -1)"
    b_an="$(tf "$B_IIH" isis.hello.digest.a | tail -1)"
    tcheck "$A_IIH" isis.hello.digest.d "$(( (b_an + 1) % 4 ))"
    tcheck "$B_IIH" isis.hello.digest.d "$(( (a_an + 1) % 4 ))"
    tcheck "$A_LSP" isis.lsp.checksum.status 1
    tcheck "$A_LSP" isis.lsp.clv_nlpid.nlpid 0xc1
    tcheck "$A_LSP" isis.lsp.mt_cap.spsourceid 0x00000001
    tcheck "$A_LSP" isis.lsp.mt_cap_spb_instance.v False
    # d (flooded on through a): its auto-allocated SPSourceID carries the V bit.
    tcheck "$D_LSP" isis.lsp.mt_cap_spb_instance.v True
    d_src="$(tf "$D_LSP" isis.lsp.mt_cap.spsourceid | tail -1)"
    if [[ "$d_src" == 0x00002183 ]]; then
      printf "ok    %-44s %s\n" "d: isis.lsp.mt_cap.spsourceid" "$d_src"
    else
      fail "tshark: d advertises SPSourceID \"$d_src\" in its last captured LSP, want 0x00002183"
    fi
    tcheck "$A_LSP" isis.lsp.mt_cap_spb_instance.vlanid_tuple.basevid "100,4051,4052"
    tcheck "$A_LSP" isis.lsp.mt_cap_spb_instance.vlanid_tuple.spvid "101,0,0"
    tcheck "$A_LSP" isis.lsp.mt_cap_spb_instance.vlanid_tuple.ect "8438273,8438273,8438274"
    tcheck "$A_LSP" isis.lsp.mt_cap_spbm_service_identifier.i_sid "0x002710,0x004e20"
    tcheck "$A_LSP" isis.lsp.mt_cap_spbm_service_identifier.t "True,True"
    tcheck "$A_LSP" isis.lsp.mt_cap_spbm_service_identifier.r "True,True"
    tcheck "$A_LSP" isis.lsp.spb.link_metric "0x00000a,0x00000a"
    tcheck "$A_LSP" isis.lsp.spb.port_id "0x8001,0x8002"
    tcheck "$A_LSP" isis.lsp.spb.mac_address 01:00:5e:00:00:01
    tcheck "$A_LSP" isis.lsp.spb.mac_address.t True
    tcheck "$A_LSP" isis.lsp.spb.mac_address.r False
    tcheck "$B_LSP" isis.lsp.mt_cap_spbm_service_identifier.i_sid 0x004e20
    tcheck "$B_LSP" isis.lsp.mt_cap_spbm_service_identifier.t True
    tcheck "$B_LSP" isis.lsp.mt_cap_spbm_service_identifier.r False
    # c`s links to b and d in use, the one to f SPB operationally down.
    C_LSP="isis.lsp.lsp_id == 0200.5e00.0003.00-00"
    F_LSP="isis.lsp.lsp_id == 0200.5e00.0006.00-00"
    tcheck "$C_LSP" isis.lsp.spb.link_metric "0x00000a,0x00000a,0xffffff"
    tcheck "$F_LSP" isis.lsp.spb.link_metric 0xffffff
    bad="$(tf "isis && (_ws.expert || _ws.malformed)" frame.number | wc -l)"
    if [[ $bad == 0 ]]; then
      echo "ok    no expert-info or malformed item in $frames IS-IS frames"
    else
      fail "$bad IS-IS frame(s) with expert-info or malformed items"
      tshark -r "$WORK/ab.copy.pcap" -Y "isis && (_ws.expert || _ws.malformed)" -V 2>/dev/null | grep -E "Expert|Malformed" | sort | uniq -c | head
    fi
  else
    echo "SKIP: Wireshark check (tshark or tcpdump not installed)"
  fi

  if [[ $ok -ne 1 ]]; then
    for n in a b c d e f; do echo "--- $n log ---"; tail -40 "$WORK/$n.log"; done
  fi
  exit $(( ok == 1 ? 0 : 1 ))
'
echo "spb smoke test: OK"
