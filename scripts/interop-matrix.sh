#!/usr/bin/env bash
# The interoperability matrix: every case in scripts/interop/ against every
# independent peer (FRR, BIRD), each in its own rootless namespaces. Prints the
# case x peer matrix and leaves the release evidence in one directory.
#
# Usage:
#   bash scripts/interop-matrix.sh [--case NAME[,NAME...]] [--peer frr|bird[,...]] [--jobs N] [--list]
#
# --jobs runs N cells at the same time (default 1). The cells share nothing but the
# CPU: they spend most of their time waiting for protocol timers.
#
# A BFD cell that fails on a busy machine may only have waited for a CPU. Real-time
# priority rules that out: sudo chrt --rr 1 sudo -u "$USER" bash scripts/interop-matrix.sh ...
#
# Environment:
#   WREN_INTEROP_OUT           evidence directory (default target/interop/<timestamp>)
#   WREN                       the wren binary under test (default: target/debug/wren,
#                              built if missing)
#   WREN_INTEROP_FRR / _BIRD   installation prefix of a peer to use instead of the
#                              pinned nixpkgs build; WREN_INTEROP_TCPDUMP likewise
#                              names a tcpdump binary
#   WREN_INTEROP_BIRD_ATTR     nixpkgs attribute for BIRD (default bird3; bird2 works)
#   WREN_INTEROP_CASE_TIMEOUT  seconds before a hung case is killed (default 300)
#   WREN_INTEROP_STRICT        1: ignore the declarations of known defects, to test a
#                              build that is meant to fix one
#
# Verdicts per cell: PASS, FAIL, SKIP (could not run: no peer build, no user
# namespaces — never a pass), N/A (the case does not apply to that peer by design)
# and XFAIL (a documented Wren defect reproduced exactly as documented).
#
# Exit status: 0 when every cell is PASS, N/A or XFAIL; 1 when any cell FAILed;
# 2 when nothing failed but something was skipped — a run that skipped a case has
# not shown that case works, so it is not reported as a success.
#
# Evidence layout (under WREN_INTEROP_OUT):
#   versions.txt     wren version and commit, peer/tool versions and store paths,
#                    pinned nixpkgs revision, kernel, iproute2
#   results.tsv      case, peer, verdict, seconds, reason — one line per cell
#   matrix.md        the matrix as a Markdown table, plus the reason for every
#                    cell that is not PASS
#   <case>/<peer>/   per cell: result, checks.txt (every assertion), run.log,
#                    wren.toml + wren.log, the peer's configuration and logs
#                    (frr/ or bird.conf + bird.log), capture.pcap (or
#                    capture.skipped with the reason), and snap-<phase>/ with
#                    `wren show` output, vtysh/birdc output and both kernels'
#                    routing tables at each phase of the case
set -euo pipefail

# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/interop/lib.sh"

ALL_CASES=(
  dual-stack unnumbered filters max-prefix bfd bfd-multihop bfd-multihop-reroute evpn withdraw restart bgp-bfd-flap tcp-ao large-table
  ospf-p2p ospf-broadcast ospf-mtu9000 ospf-rid-order ospf-auth-text ospf-auth-md5
  ospf-stub ospf-nssa ospf-nssa-address ospf-forward-addr ospf-loopback ospf-bfd
  ospf-lan ospf-lan-resign ospf-parallel ospf-quick-restart ospf-restart-changed ospf-same-address ospf-one-way
  ospf-parallel-one-way ospf-planned-restart ospf-planned-lan-dr ospf-planned-lan-backup
  ospf-planned-lan-other
  ospf-ids ospf-ids-area ospf-areas-border ospf-areas-inside ospf-areas-ring ospf-areas-nssa
  ospf3-p2p ospf3-broadcast ospf3-broadcast-peer ospf3-mtu9000 ospf3-auth ospf3-forward-addr
  ospf3-loopback ospf3-bfd
  ospf3-lan ospf3-lan-split ospf3-lan-resign ospf3-parallel ospf3-quick-restart ospf3-restart-changed ospf3-one-way
  ospf3-parallel-one-way
  ospf3-areas-border ospf3-areas-inside ospf3-areas-ring
  rip ripng babel babel-dual babel-withdraw babel-flap babel-quick-restart
  isis isis-v6 isis-lan isis-attached isis-auth isis-parallel reinstall
  link-down-ospf link-down-ospf3 link-down-ospf3-bfd link-down-isis
  link-down-rip link-down-ripng link-down-babel link-down-bgp
)
ALL_PEERS=(frr bird)
# Two minutes and more: started first, so that a parallel run does not end with them.
SLOW_CASES=" ospf3-bfd ospf3-broadcast ospf3-broadcast-peer ospf3-lan ospf3-lan-split ospf-bfd ospf-broadcast "

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; }

cases=("${ALL_CASES[@]}")
peers=("${ALL_PEERS[@]}")
jobs=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --case) IFS=, read -ra cases <<<"${2:?--case needs a value}"; shift 2 ;;
    --peer) IFS=, read -ra peers <<<"${2:?--peer needs a value}"; shift 2 ;;
    --jobs) jobs="${2:?--jobs needs a value}"; shift 2 ;;
    --list) printf '%s\n' "${ALL_CASES[@]}"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || { echo "--jobs needs a positive number" >&2; exit 2; }
for c in "${cases[@]}"; do
  [[ -f "$INTEROP_LIB_DIR/$c.sh" ]] || { echo "no such case: $c (see --list)" >&2; exit 2; }
done
for p in "${peers[@]}"; do
  [[ "$p" == frr || "$p" == bird ]] || { echo "no such peer: $p (frr, bird)" >&2; exit 2; }
done

interop_out_dir
OUT="$WREN_INTEROP_OUT"
say "evidence directory: $OUT"
if ! interop_resolve_wren; then
  echo "could not build wren" >&2
  exit 1
fi
say "resolving the pinned peers (nixpkgs $INTEROP_NIXPKGS_REV) ..."
interop_resolve_tools

first_line() { "$@" 2>&1 | head -n1 || true; }

write_versions() {
  local commit dirty=""
  commit="$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
  if [[ -n "$(git -C "$REPO" status --porcelain --untracked-files=no 2>/dev/null)" ]]; then
    dirty=" (working tree modified)"
  fi
  {
    echo "date:            $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "wren:            $(first_line "$WREN" --version)"
    echo "wren binary:     $WREN"
    echo "wren commit:     $commit$dirty"
    echo "wren describe:   $(git -C "$REPO" describe --tags --always --dirty 2>/dev/null || echo unknown)"
    echo "nixpkgs:         $INTEROP_FLAKE"
    if [[ -n "${WREN_INTEROP_FRR:-}" ]]; then
      echo "frr:             $(first_line "$WREN_INTEROP_FRR/libexec/frr/bgpd" --version)"
      echo "frr path:        $WREN_INTEROP_FRR"
    else
      echo "frr:             not available"
    fi
    if [[ -n "${WREN_INTEROP_BIRD:-}" ]]; then
      echo "bird:            $(first_line "$WREN_INTEROP_BIRD/bin/bird" --version)"
      echo "bird path:       $WREN_INTEROP_BIRD"
    else
      echo "bird:            not available"
    fi
    if [[ -n "${WREN_INTEROP_TCPDUMP:-}" ]]; then
      echo "tcpdump:         $(first_line "$WREN_INTEROP_TCPDUMP" --version)"
      echo "tcpdump path:    $WREN_INTEROP_TCPDUMP"
    else
      echo "tcpdump:         not available (no captures)"
    fi
    echo "kernel:          $(uname -srm)"
    echo "iproute2:        $(first_line ip -V)"
    echo "util-linux:      $(first_line unshare --version)"
  } >"$OUT/versions.txt"
}
write_versions
sed 's/^/  /' "$OUT/versions.txt"

# Run one cell and leave its duration next to its result.
run_cell() {  # <case> <peer>
  local t0 line reason=""
  t0=$(date +%s)
  bash "$INTEROP_LIB_DIR/$1.sh" "$2" >/dev/null 2>&1 || true
  mkdir -p "$OUT/$1/$2"
  echo "$(( $(date +%s) - t0 ))" >"$OUT/$1/$2/seconds"
  line="$(cell_result "$1" "$2")"
  [[ "$line" == *$'\t'* ]] && reason="${line#*$'\t'}"
  say "$(printf '%-17s %-5s %-6s %4ss  %s' "$1" "$2" "${line%%$'\t'*}" "$(cat "$OUT/$1/$2/seconds")" "$reason")"
}
cell_result() {  # <case> <peer>
  if [[ -s "$OUT/$1/$2/result" ]]; then head -n1 "$OUT/$1/$2/result"; else printf 'FAIL\tthe case left no result\n'; fi
}

started=$(date +%s)
running=0
slow=() quick=()
for c in "${cases[@]}"; do
  if (( jobs > 1 )) && [[ "$SLOW_CASES" == *" $c "* ]]; then slow+=("$c"); else quick+=("$c"); fi
done
for c in "${slow[@]}" "${quick[@]}"; do
  for p in "${peers[@]}"; do
    if (( running >= jobs )); then wait -n; running=$((running - 1)); fi
    run_cell "$c" "$p" &
    running=$((running + 1))
  done
done
wait

printf 'case\tpeer\tverdict\tseconds\treason\n' >"$OUT/results.tsv"
declare -A VERDICT
n_fail=0 n_skip=0
for c in "${cases[@]}"; do
  for p in "${peers[@]}"; do
    line="$(cell_result "$c" "$p")"
    verdict="${line%%$'\t'*}"
    reason=""
    [[ "$line" == *$'\t'* ]] && reason="${line#*$'\t'}"
    VERDICT[$c/$p]="$verdict"
    case "$verdict" in
      PASS|N/A|XFAIL) ;;
      SKIP) n_skip=$((n_skip + 1)) ;;
      *) n_fail=$((n_fail + 1)) ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$c" "$p" "$verdict" "$(cat "$OUT/$c/$p/seconds")" "$reason" >>"$OUT/results.tsv"
  done
done
total=$(( $(date +%s) - started ))

{
  echo "# Wren interoperability matrix"
  echo
  echo "$(sed -n 's/^wren: *//p' "$OUT/versions.txt") at $(sed -n 's/^wren commit: *//p' "$OUT/versions.txt")."
  echo "Peers: $(sed -n 's/^frr: *//p' "$OUT/versions.txt"); $(sed -n 's/^bird: *//p' "$OUT/versions.txt")."
  echo
  printf '| case |'; printf ' %s |' "${peers[@]}"; echo
  printf '|---|'; printf -- '---|%.0s' "${peers[@]}"; echo
  for c in "${cases[@]}"; do
    printf '| %s |' "$c"
    for p in "${peers[@]}"; do printf ' %s |' "${VERDICT[$c/$p]}"; done
    echo
  done
  echo
  if awk -F'\t' 'NR > 1 && $3 != "PASS" {found=1} END {exit !found}' "$OUT/results.tsv"; then
    echo "Not PASS:"
    echo
    awk -F'\t' 'NR > 1 && $3 != "PASS" {printf "- %s/%s: %s — %s\n", $1, $2, $3, $5}' "$OUT/results.tsv"
    echo
  fi
  echo "Run time: ${total}s. Evidence per cell under <case>/<peer>/."
} >"$OUT/matrix.md"

echo
cat "$OUT/matrix.md"
echo
say "evidence: $OUT"
if (( n_fail > 0 )); then
  exit 1
fi
if (( n_skip > 0 )); then
  say "$n_skip cell(s) skipped: not a pass"
  exit 2
fi
exit 0
