#!/usr/bin/env bash
# Driver for the cargo-fuzz workspace: what .github/workflows/fuzz.yml runs,
# and what a maintainer runs by hand to get the same verdict locally.
#
#   fuzz/ci.sh toolchain          print the pinned nightly (fuzz/rust-toolchain.toml)
#   fuzz/ci.sh targets            print the fuzz targets, one per line
#   fuzz/ci.sh build              build every target (ASan, debug assertions)
#   fuzz/ci.sh pack FILE.tar      tar the built target binaries
#   fuzz/ci.sh replay [TARGET..]  run the committed seeds and regressions once
#   fuzz/ci.sh run TARGET SECS    replay, then fuzz TARGET for SECS seconds
#   fuzz/ci.sh cmin TARGET        shrink TARGET's working corpus to a minimal set
#   fuzz/ci.sh report FILE        summarise the results of the targets in FILE
#   fuzz/ci.sh all [SECS]         build, run every target (default 20 s), report
#
# The target list is never kept by hand: it is `cargo fuzz list`, i.e. the
# [[bin]] tables of fuzz/Cargo.toml, cross-checked against fuzz_targets/*.rs.
#
# A target passes only if libFuzzer ran to the end of its time budget and said
# so ("Done N runs in S second(s)") without leaving a crash, timeout, OOM or
# leak reproducer. A run that was killed, interrupted or never started is a
# failure, not a pass. Each `run` writes ci-results/TARGET.tsv and .log;
# `report` fails for every listed target without a passing result.
#
# Directories, all under fuzz/ and ignored by git:
#   ci-corpus/TARGET/   the working corpus (CI keeps it in actions/cache)
#   ci-results/         one TSV line and the full libFuzzer log per target
#   artifacts/TARGET/   libFuzzer's reproducers (cargo-fuzz's convention)
# Committed, and replayed before every run:
#   corpus/TARGET/       hand-made seeds
#   regressions/TARGET/  reproducers of past crashes; see README.md

set -euo pipefail

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(dirname "$FUZZ_DIR")"
TRIPLE="x86_64-unknown-linux-gnu"
BIN_DIR="${FUZZ_BIN_DIR:-$FUZZ_DIR/target/$TRIPLE/release}"
RESULTS="$FUZZ_DIR/ci-results"
WORK_CORPUS="$FUZZ_DIR/ci-corpus"
ARTIFACTS="$FUZZ_DIR/artifacts"

# One input that runs longer than this is a hang, reported as a timeout.
INPUT_TIMEOUT_SECS=10
RSS_LIMIT_MB=2048
# libFuzzer stops itself at the budget; this much more and it is killed, and
# the run counts as interrupted.
GRACE_SECS=120
MINIMIZE_SECS=60
# Parallel runs for `all`; each libFuzzer process is single-threaded.
JOBS="${FUZZ_JOBS:-$(($(nproc) / 2 > 0 ? $(nproc) / 2 : 1))}"

die() {
  echo "::error::$*" >&2
  exit 1
}

toolchain() {
  local tc
  tc="$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$FUZZ_DIR/rust-toolchain.toml")"
  [[ -n "$tc" ]] || die "no channel in fuzz/rust-toolchain.toml"
  printf '%s\n' "$tc"
}

cargo_fuzz() {
  local tc
  tc="$(toolchain)"
  (cd "$REPO" && cargo "+$tc" fuzz "$@")
}

targets() {
  local out name f
  local -a listed missing=()
  local -A known=()
  out="$(cargo_fuzz list)" || die "cargo fuzz list failed"
  mapfile -t listed <<<"$out"
  [[ -n "${listed[0]:-}" ]] || die "cargo fuzz list found no fuzz targets in fuzz/Cargo.toml"
  for name in "${listed[@]}"; do known[$name]=1; done
  # A source file nobody registered would be silently never fuzzed.
  for f in "$FUZZ_DIR"/fuzz_targets/*.rs; do
    name="$(basename "$f" .rs)"
    [[ -n "${known[$name]:-}" ]] || missing+=("$name")
  done
  ((${#missing[@]} == 0)) ||
    die "fuzz_targets/ has sources with no [[bin]] in fuzz/Cargo.toml: ${missing[*]}"
  for name in "${listed[@]}"; do
    grep -qF "| \`$name\` |" "$FUZZ_DIR/README.md" ||
      echo "::warning::fuzz/README.md has no row for the fuzz target $name" >&2
  done
  printf '%s\n' "${listed[@]}"
}

# The target list, as an array, failing the script if it cannot be derived.
load_targets() {
  local out
  out="$(targets)" || exit 1
  mapfile -t TARGETS <<<"$out"
}

build() {
  local t
  local -a failed=()
  local -A seen=()
  load_targets
  # The fuzz workspace has no committed lockfile; start from the root one so the
  # decoders are fuzzed against the dependency versions the daemon ships with.
  [[ -f "$FUZZ_DIR/Cargo.lock" ]] || cp "$REPO/Cargo.lock" "$FUZZ_DIR/Cargo.lock"
  if ! cargo_fuzz build; then
    # Name every target that does not build, not just the first one cargo hit.
    for t in "${TARGETS[@]}"; do
      cargo_fuzz build "$t" >/dev/null 2>&1 || failed+=("$t")
    done
    ((${#failed[@]})) || failed=("(cargo fuzz build failed; no single target reproduces it)")
  fi
  for t in "${failed[@]}"; do seen[$t]=1; done
  for t in "${TARGETS[@]}"; do
    [[ -x "$BIN_DIR/$t" || -n "${seen[$t]:-}" ]] || failed+=("$t")
  done
  if ((${#failed[@]})); then
    for t in "${failed[@]}"; do echo "::error::fuzz target failed to build: $t"; done
    exit 1
  fi
  echo "built ${#TARGETS[@]} fuzz targets with $(toolchain)"
}

pack() {
  local out="${1:?usage: fuzz/ci.sh pack FILE.tar}"
  load_targets
  tar -C "$BIN_DIR" -cf "$out" "${TARGETS[@]}"
  echo "packed ${#TARGETS[@]} targets into $out"
}

# Every committed seed and regression input of TARGET, one path per line.
committed_inputs() {
  local t="$1" d f
  for d in "$FUZZ_DIR/corpus/$t" "$FUZZ_DIR/regressions/$t"; do
    [[ -d "$d" ]] || continue
    for f in "$d"/*; do
      [[ -f "$f" ]] && printf '%s\n' "$f"
    done
  done
  return 0
}

# Run each committed input once, separately, so a failure names its file.
# Returns 1 if one fails; REPLAY_FAILED holds the failing paths.
REPLAY_FAILED=()
replay_target() {
  local t="$1" bin="$BIN_DIR/$1" f n=0 out
  local -a inputs
  [[ -x "$bin" ]] || die "$t: no binary at $bin (run fuzz/ci.sh build)"
  REPLAY_FAILED=()
  mapfile -t inputs < <(committed_inputs "$t")
  for f in "${inputs[@]}"; do
    n=$((n + 1))
    if ! out="$("$bin" -runs=0 -timeout="$INPUT_TIMEOUT_SECS" -rss_limit_mb="$RSS_LIMIT_MB" "$f" 2>&1)"; then
      printf '%s\n' "$out" | tail -n 40
      echo "::error::$t: committed input ${f#"$REPO"/} fails"
      REPLAY_FAILED+=("${f#"$REPO"/}")
    fi
  done
  echo "$t: replayed $n committed input(s), ${#REPLAY_FAILED[@]} failed"
  ((${#REPLAY_FAILED[@]} == 0))
}

replay() {
  local t rc=0
  local -a TARGETS
  if (($#)); then TARGETS=("$@"); else load_targets; fi
  for t in "${TARGETS[@]}"; do
    replay_target "$t" || rc=1
  done
  return "$rc"
}

# record TARGET STATUS RUNS EXECS_PER_SEC SECONDS COV CORPUS DETAIL
record() {
  local line
  line="$(printf '%s\t' "$@")"
  line="${line%$'\t'}"
  printf '%s\n' "$line" >"$RESULTS/$1.tsv"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      echo "| Target | Result | Runs | Exec/s | Seconds | Coverage | Corpus | Detail |"
      echo "|---|---|---:|---:|---:|---:|---:|---|"
      summary_row "$line"
    } >>"$GITHUB_STEP_SUMMARY"
  fi
}

summary_row() {
  local t st runs eps secs cov corp detail
  IFS=$'\t' read -r t st runs eps secs cov corp detail <<<"$1"
  [[ "$st" == ok ]] || st="**$st**"
  # shellcheck disable=SC2016 # the backticks are Markdown, not a command
  printf '| `%s` | %s | %s | %s | %s | %s | %s | %s |\n' \
    "$t" "$st" "$runs" "$eps" "$secs" "$cov" "$corp" "$detail"
}

# The newest reproducer libFuzzer wrote for TARGET after the MARKER file.
new_reproducer() {
  local t="$1" marker="$2"
  find "$ARTIFACTS/$t" -maxdepth 1 -type f -newer "$marker" \
    \( -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' -o -name 'leak-*' \) \
    -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-
}

run_target() {
  local t="${1:?usage: fuzz/ci.sh run TARGET SECONDS}" secs="${2:?usage: fuzz/ci.sh run TARGET SECONDS}"
  local bin="$BIN_DIR/$t" log="$RESULTS/$t.log" marker="$RESULTS/$t.start"
  local rc=0 st runs eps cov corp detail="" repro="" d done_line elapsed=0
  [[ "$secs" =~ ^[1-9][0-9]*$ ]] || die "seconds must be a positive integer, got '$secs'"
  mkdir -p "$RESULTS" "$WORK_CORPUS/$t" "$ARTIFACTS/$t"
  rm -f "$RESULTS/$t.tsv"
  if [[ ! -x "$bin" ]]; then
    record "$t" missing 0 0 0 0 0 "no binary at ${bin#"$REPO"/}"
    die "$t: no binary at $bin"
  fi

  # 1. The committed seeds and regressions, each on its own: a known crash must
  #    stay fixed, and naming the file beats rediscovering it by mutation.
  if ! replay_target "$t" >"$log" 2>&1; then
    record "$t" regression 0 0 0 0 0 "fails: ${REPLAY_FAILED[*]}"
    echo "::error::$t: committed input(s) fail: ${REPLAY_FAILED[*]}"
    tail -n 40 "$log"
    return 1
  fi
  tail -n 1 "$log"

  # 2. Fuzz. New inputs go to the first corpus directory, the working one; the
  #    committed seeds and regressions are read as starting points only.
  local -a corpora=("$WORK_CORPUS/$t")
  for d in "$FUZZ_DIR/corpus/$t" "$FUZZ_DIR/regressions/$t"; do
    [[ -d "$d" ]] && corpora+=("$d")
  done
  touch "$marker"
  echo "$t: fuzzing for $secs s ($(find "$WORK_CORPUS/$t" -type f | wc -l) inputs in the working corpus)"
  timeout --signal=INT --kill-after=30 "$((secs + GRACE_SECS))" \
    "$bin" -max_total_time="$secs" -timeout="$INPUT_TIMEOUT_SECS" \
    -rss_limit_mb="$RSS_LIMIT_MB" -print_final_stats=1 \
    -artifact_prefix="$ARTIFACTS/$t/" "${corpora[@]}" >>"$log" 2>&1 || rc=$?

  # "Done N runs in S second(s)" is how libFuzzer ends a run that used its whole
  # budget; without it the run did not finish, whatever the exit status says.
  done_line="$(grep -E '^Done [0-9]+ runs in [0-9]+ second' "$log" | tail -1)" || true
  runs="$(sed -n 's/^stat::number_of_executed_units: *\([0-9]*\).*/\1/p' "$log" | tail -1)"
  eps="$(sed -n 's/^stat::average_exec_per_sec: *\([0-9]*\).*/\1/p' "$log" | tail -1)"
  [[ "$done_line" =~ in\ ([0-9]+)\ second ]] && elapsed="${BASH_REMATCH[1]}"
  cov="$(grep -E '^#[0-9]+[[:space:]]+(DONE|INITED|NEW|REDUCE|pulse)' "$log" | tail -1 |
    sed -n 's/.* cov: \([0-9]*\).*/\1/p')"
  corp="$(find "$WORK_CORPUS/$t" -type f | wc -l)"
  repro="$(new_reproducer "$t" "$marker")"
  rm -f "$marker"

  if [[ -n "$repro" ]]; then
    st="$(basename "$repro")"
    st="${st%%-*}"
    detail="${repro#"$REPO"/}"
  elif ((rc == 0)) && [[ -n "$done_line" ]]; then
    st=ok
  elif ((rc == 124 || rc == 137 || rc == 72)) || [[ -z "$done_line" ]]; then
    # 72 is libFuzzer's exit after SIGINT, 124/137 timeout(1)'s.
    st=interrupted
    detail="exit $rc, no 'Done N runs' line"
  else
    st=error
    detail="exit $rc"
  fi

  # A crash is minimized while it is cheap; timeouts and OOMs are kept as found.
  if [[ "$st" == crash ]]; then
    local min
    min="$ARTIFACTS/$t/minimized-$(basename "$repro")"
    echo "$t: minimizing $repro (at most ${MINIMIZE_SECS} s)"
    if timeout --kill-after=10 "$((MINIMIZE_SECS + 30))" "$bin" -minimize_crash=1 -runs=255 \
      -max_total_time="$MINIMIZE_SECS" -exact_artifact_path="$min" "$repro" >"$RESULTS/$t.tmin.log" 2>&1 &&
      [[ -s "$min" ]]; then
      detail="$detail (minimized: ${min#"$REPO"/})"
    else
      echo "$t: minimization did not finish; the unminimized reproducer is kept"
    fi
  fi

  record "$t" "$st" "${runs:-0}" "${eps:-0}" "$elapsed" "${cov:-0}" "$corp" "$detail"
  if [[ "$st" == ok ]]; then
    echo "$t: ok — ${runs:-0} runs in $elapsed s, ${eps:-0} exec/s, cov ${cov:-0}, corpus $corp"
    return 0
  fi
  echo "::error::$t: $st${detail:+ — $detail}"
  tail -n 60 "$log"
  return 1
}

cmin() {
  local t="${1:?usage: fuzz/ci.sh cmin TARGET}" bin="$BIN_DIR/$1"
  local dir="$WORK_CORPUS/$1" tmp before after
  [[ -x "$bin" ]] || die "$t: no binary at $bin"
  [[ -d "$dir" ]] || { echo "$t: no working corpus to minimize"; return 0; }
  tmp="$dir.cmin"
  rm -rf "$tmp"
  mkdir -p "$tmp" "$RESULTS"
  before="$(find "$dir" -type f | wc -l)"
  if timeout --kill-after=10 600 "$bin" -merge=1 -timeout="$INPUT_TIMEOUT_SECS" \
    -rss_limit_mb="$RSS_LIMIT_MB" "$tmp" "$dir" >>"$RESULTS/$t.cmin.log" 2>&1; then
    rm -rf "$dir"
    mv "$tmp" "$dir"
    after="$(find "$dir" -type f | wc -l)"
    echo "$t: corpus minimized from $before to $after inputs"
  else
    rm -rf "$tmp"
    echo "::warning::$t: corpus minimization failed; keeping all $before inputs"
  fi
}

report() {
  local list="${1:?usage: fuzz/ci.sh report TARGETS_FILE}" t line rc=0 n=0
  local -a rows=() bad=()
  while IFS= read -r t; do
    [[ -n "$t" ]] || continue
    n=$((n + 1))
    if [[ -f "$RESULTS/$t.tsv" ]]; then
      line="$(<"$RESULTS/$t.tsv")"
    else
      line="$t"$'\t'"no result"$'\t0\t0\t0\t0\t0\t'"the run never finished: cancelled, timed out or not started"
    fi
    rows+=("$line")
    [[ "$(cut -f2 <<<"$line")" == ok ]] || bad+=("$t")
  done <"$list"

  {
    echo "### Fuzzing: $((n - ${#bad[@]})) of $n targets passed"
    echo
    echo "| Target | Result | Runs | Exec/s | Seconds | Coverage | Corpus | Detail |"
    echo "|---|---|---:|---:|---:|---:|---:|---|"
    for line in "${rows[@]}"; do summary_row "$line"; done
  } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

  if ((n == 0)); then
    echo "::error::the fuzz target list is empty"
    rc=1
  fi
  for t in "${bad[@]}"; do
    echo "::error::fuzz target $t did not pass"
    rc=1
  done
  return "$rc"
}

all() {
  local secs="${1:-20}" list rc=0
  build
  load_targets
  mkdir -p "$RESULTS"
  # A result left over from an earlier run must not stand in for this one.
  rm -f "$RESULTS"/*.tsv
  list="$RESULTS/targets.txt"
  printf '%s\n' "${TARGETS[@]}" >"$list"
  echo "fuzzing ${#TARGETS[@]} targets for $secs s each, $JOBS at a time"
  printf '%s\n' "${TARGETS[@]}" |
    xargs -P "$JOBS" -I{} "$FUZZ_DIR/ci.sh" run {} "$secs" || true
  report "$list" || rc=1
  return "$rc"
}

cmd="${1:-}"
shift || true
case "$cmd" in
toolchain) toolchain ;;
targets) targets ;;
build) build ;;
pack) pack "$@" ;;
replay) replay "$@" ;;
run) run_target "$@" ;;
cmin) cmin "$@" ;;
report) report "$@" ;;
all) all "$@" ;;
*)
  sed -n '2,13s/^# \{0,1\}//p' "${BASH_SOURCE[0]}" >&2
  exit 2
  ;;
esac
