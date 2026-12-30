#!/usr/bin/env bash
set -euo pipefail
# awk parses decimals by LC_NUMERIC, which an inherited LC_ALL would override.
export LC_ALL=C

# Only a warning at the classic 4.5: max t is the maximum over 101 cropped t-tests on
# a noisy runner. 10 is t_threshold_moderate, the failure level of dudect.h. A large
# leak exceeds it again on reruns, a disturbance of the runner rarely does.
WARN_T=4.5
FAIL_T=10
MAX_RUNS=3

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <bench-binary> <bench-name>..." >&2
  exit 2
fi

bin=$1
shift

first=$(mktemp)
rerun=$(mktemp)
trap 'rm -f "$first" "$rerun"' EXIT

run_bin() {
  local out=$1
  shift
  if ! "$bin" "$@" | tee "$out"; then
    echo "::error::dudect: '$bin${*:+ $*}' exited with an error"
    return 1
  fi
  if ! grep -q '^dudect benches complete' "$out"; then
    echo "::error::dudect: '$bin${*:+ $*}' did not complete"
    return 1
  fi
}

# Spacing may vary and n may carry a sign, since dudect-bencher owns the format.
parse_result() {
  local out=$1 bench=$2 line
  line=$(grep -E "^bench +${bench} +\.\.\. *: *n *==" "$out" | tail -n 1 || true)
  if [ -z "$line" ]; then
    echo "::error::dudect: no result for ${bench}"
    return 1
  fi
  N=$(sed -E 's/.*[[:space:]:]n[[:space:]]*==[[:space:]]*\+?([0-9]+(\.[0-9]+)?)M.*/\1/' <<<"$line")
  T=$(sed -E 's/.*max t[[:space:]]*=[[:space:]]*([+-]?[0-9]+(\.[0-9]+)?)[[:space:]]*,.*/\1/' <<<"$line")
  if ! [[ "$T" =~ ^[+-]?[0-9]+(\.[0-9]+)?$ && "$N" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "::error::dudect: cannot parse result for ${bench}: ${line}"
    return 1
  fi
}

# An awk error (exit > 1) must fail the gate, not read as "within".
abs_above() {
  local rc=0
  awk -v t="$1" -v l="$2" 'BEGIN { a = (t < 0) ? -t : t; exit !(a > l) }' || rc=$?
  case $rc in
    0) ABOVE=1 ;;
    1) ABOVE=0 ;;
    *)
      echo "::error::dudect: comparing |${1}| with ${2} failed (awk exit ${rc})"
      return 1
      ;;
  esac
}

status=0
if ! run_bin "$first"; then
  status=1
fi

need=$((MAX_RUNS / 2 + 1))
for bench in "$@"; do
  if ! parse_result "$first" "$bench"; then
    status=1
    continue
  fi
  if ! abs_above "$T" "$FAIL_T"; then
    status=1
    continue
  fi
  if [ "$ABOVE" -eq 0 ]; then
    if ! abs_above "$T" "$WARN_T"; then
      status=1
    elif [ "$ABOVE" -eq 1 ]; then
      echo "::warning::${bench}: max t = ${T} (n = ${N}M), above ${WARN_T} but within ${FAIL_T}"
    else
      echo "::notice::${bench}: max t = ${T} (n = ${N}M), |t| <= ${WARN_T}"
    fi
    continue
  fi

  echo "::warning::${bench}: max t = ${T} (n = ${N}M) exceeds ${FAIL_T}; rerunning to confirm"
  ts=$T
  above=1
  runs=1
  broken=0
  while [ "$above" -lt "$need" ] && [ $((runs - above)) -lt "$need" ]; do
    runs=$((runs + 1))
    if ! run_bin "$rerun" --filter "$bench" || ! parse_result "$rerun" "$bench" \
      || ! abs_above "$T" "$FAIL_T"; then
      broken=1
      break
    fi
    ts="$ts, $T"
    above=$((above + ABOVE))
  done

  if [ "$broken" -eq 1 ]; then
    status=1
  elif [ "$above" -ge "$need" ]; then
    echo "::error::${bench}: timing leak, max t = ${ts}; |t| > ${FAIL_T} in ${above} of ${runs} runs"
    status=1
  else
    echo "::warning::${bench}: max t = ${ts}; |t| > ${FAIL_T} in ${above} of ${runs} runs, not confirmed"
  fi
done

exit "$status"
