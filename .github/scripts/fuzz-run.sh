#!/usr/bin/env bash
# Run one fuzz target for .github/workflows/fuzz.yml, from the crate directory.
#
# This repository is public and a crashing input can be a working exploit, so
# nothing the fuzzer prints may reach the job log. Fuzzer output goes to a file
# under RUNNER_TEMP; this script prints fixed strings and, after a clean run,
# numeric libFuzzer statistics only.
set -euo pipefail

: "${RUNNER_TEMP:?}" "${GITHUB_OUTPUT:?}"

# The "Run fuzzer" step in fuzz.yml times out after 270 minutes: this cap, plus
# libFuzzer's default 1200 s per-input timeout, plus slack. Raise both together.
MAX_DURATION=14400

fail() {
  echo "::error::$1"
  exit 1
}

self_test=false
if [ "${FUZZ_SELF_TEST:-false}" = "true" ]; then
  self_test=true
fi

[[ "${FUZZ_TARGET:-}" =~ ^[a-z0-9_]+$ ]] || fail "FUZZ_TARGET is not a fuzz target name"
[ -d fuzz ] || fail "fuzz-run.sh must run from a crate directory that has a fuzz/ directory"
if [ "$self_test" = false ]; then
  [[ "${FUZZ_MAX_LEN:-}" =~ ^[1-9][0-9]{0,6}$ ]] || fail "FUZZ_MAX_LEN must be a positive integer"
  if ! [[ "${FUZZ_DURATION:-}" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$FUZZ_DURATION" -gt "$MAX_DURATION" ]; then
    fail "duration must be an integer number of seconds from 1 to ${MAX_DURATION}"
  fi
fi

artifact_dir="fuzz/artifacts/${FUZZ_TARGET}"
log="${RUNNER_TEMP}/kylix-fuzz-run.log"

# Counts entries instead of reading names: a crash file name is derived from
# the crashing input. Anything that is not a plain directory, or cannot be
# inspected, counts as present. fuzz-bundle.sh applies the same test.
artifacts_present() {
  local n
  [ -L "$artifact_dir" ] && return 0
  [ -e "$artifact_dir" ] || return 1
  [ -d "$artifact_dir" ] || return 0
  n=$(find "$artifact_dir" -mindepth 1 2>/dev/null | wc -l) || return 0
  [ "$n" -gt 0 ]
}

# A file left by an earlier run would be reported as a finding of this one.
rm -rf -- "$artifact_dir" 2>/dev/null || fail "could not clear the fuzz artifact directory"
: > "$log"

exit_code=0
if [ "$self_test" = true ]; then
  echo "Self-test: not fuzzing; writing a dummy artifact and a dummy log."
  mkdir -p "$artifact_dir"
  echo "kylix fuzz self-test: dummy artifact, not a fuzz input" > "${artifact_dir}/crash-self-test"
  echo "kylix fuzz self-test: dummy log, the fuzzer did not run" > "$log"
else
  echo "Running ${FUZZ_TARGET} for ${FUZZ_DURATION} seconds (max_len ${FUZZ_MAX_LEN})..."
  cargo +nightly fuzz run "${FUZZ_TARGET}" -- \
    -max_total_time="${FUZZ_DURATION}" \
    -max_len="${FUZZ_MAX_LEN}" \
    -print_final_stats=1 > "$log" 2>&1 || exit_code=$?
  echo "fuzz-run.sh: fuzzer exit code ${exit_code}" >> "$log"
fi

abnormal=false
if [ "$exit_code" -ne 0 ] || artifacts_present; then
  abnormal=true
fi
echo "abnormal=${abnormal}" >> "$GITHUB_OUTPUT"

if [ "$abnormal" = true ]; then
  echo "::error::Fuzz run for ${FUZZ_TARGET} ended abnormally. Its output is withheld from this log."
  # Always 1: the fuzzer's own exit code is recorded in the withheld log.
  exit 1
fi

echo "Fuzz run for ${FUZZ_TARGET} finished without findings."
# Filtered even after a clean run: a target or sanitizer can print input-derived
# text without failing. Only libFuzzer's own statistics lines pass, matched by
# their fixed key names with numeric values.
stat_line='stat::(number_of_executed_units|average_exec_per_sec|new_units_added|slowest_unit_time_sec|peak_rss_mb):[[:space:]]+[0-9]+'
runs_line='Done [0-9]+ runs in [0-9]+ second\(s\)'
done_line='#[0-9]+[[:space:]]+DONE([[:space:]]+(cov|ft|corp|lim|exec/s|rss):[[:space:]]+[0-9]+(/[0-9]+)?(b|Kb|Mb)?)+'
LC_ALL=C grep -aE "^(${stat_line}|${runs_line}|${done_line})\$" "$log" 2>/dev/null \
  || echo "No final statistics found in the fuzzer output."
