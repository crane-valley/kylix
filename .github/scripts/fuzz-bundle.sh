#!/usr/bin/env bash
# Encrypt the log and artifact directory of a fuzz run that did not succeed,
# for the holder of the age identity matching FUZZ_CRASH_AGE_RECIPIENT. Runs
# from the crate directory, after fuzz-run.sh.
#
# Output of apt, tar and age is discarded because their messages can name crash
# files and the job log is public. This script prints fixed strings only.
set -euo pipefail
export LC_ALL=C

: "${RUNNER_TEMP:?}" "${GITHUB_OUTPUT:?}"

[[ "${FUZZ_FAMILY:-}" =~ ^[a-z0-9-]+$ ]] || { echo "::error::FUZZ_FAMILY is not a crate family name"; exit 1; }
[[ "${FUZZ_TARGET:-}" =~ ^[a-z0-9_]+$ ]] || { echo "::error::FUZZ_TARGET is not a fuzz target name"; exit 1; }

log_name="kylix-fuzz-run.log"
artifact_root="fuzz/artifacts"
artifact_dir="${artifact_root}/${FUZZ_TARGET}"
out_dir="${RUNNER_TEMP}/kylix-fuzz-bundle"
out="${out_dir}/crash-${FUZZ_FAMILY}-${FUZZ_TARGET}.tar.age"

# The same test as in fuzz-run.sh, so whatever made that run abnormal counts as
# content here. Counted, not listed: a crash file name is derived from the
# crashing input.
artifacts_present() {
  local n
  [ -L "$artifact_dir" ] && return 0
  [ -e "$artifact_dir" ] || return 1
  [ -d "$artifact_dir" ] || return 0
  n=$(find "$artifact_dir" -mindepth 1 2>/dev/null | wc -l) || return 0
  [ "$n" -gt 0 ]
}

ready=false
cleanup() {
  if [ "$ready" != true ]; then
    rm -rf -- "$out_dir" 2>/dev/null || true
  fi
}
trap cleanup EXIT

no_bundle() {
  {
    echo "bundle_ready=false"
    echo "bundle_reason=$1"
  } >> "$GITHUB_OUTPUT"
  echo "$2"
  exit 0
}

tar_args=()
content=0
if [ -s "${RUNNER_TEMP}/${log_name}" ]; then
  tar_args+=(-C "$RUNNER_TEMP" "$log_name")
  content=1
fi
# Whatever is at the path goes in, not only a directory. Without -h tar stores
# a symlink as a link, so one that points out of the tree is not followed.
if [ -e "$artifact_dir" ] || [ -L "$artifact_dir" ]; then
  tar_args+=(-C "${PWD}/${artifact_root}" "$FUZZ_TARGET")
fi
if artifacts_present; then
  content=1
fi
if [ "$content" -eq 0 ]; then
  no_bundle nothing_to_bundle "No encrypted bundle: the run left no log or artifact."
fi

recipient="${FUZZ_CRASH_AGE_RECIPIENT:-}"
recipient=${recipient//[[:space:]]/}
if [ -z "$recipient" ]; then
  no_bundle no_recipient "No encrypted bundle: the repository variable FUZZ_CRASH_AGE_RECIPIENT is not set."
fi
# Cheap guard that also keeps the value from being read as an option; age
# decides whether the recipient is valid.
if ! [[ "$recipient" =~ ^age1[0-9a-z]{58}$ ]]; then
  no_bundle bad_recipient "::warning::No encrypted bundle: FUZZ_CRASH_AGE_RECIPIENT is not an age X25519 recipient."
fi

if ! command -v age >/dev/null 2>&1; then
  echo "Installing age."
  {
    sudo apt-get -o DPkg::Lock::Timeout=120 update &&
      sudo apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends age
  } >/dev/null 2>&1 </dev/null || true
  if ! command -v age >/dev/null 2>&1; then
    no_bundle age_unavailable "::warning::No encrypted bundle: age could not be installed."
  fi
fi

rm -rf -- "$out_dir"
mkdir -p "$out_dir"

set +e
tar -cf - "${tar_args[@]}" 2>/dev/null | age -r "$recipient" -o "$out" >/dev/null 2>&1
status=("${PIPESTATUS[@]}")
set -e

# age is checked first: when it stops early, tar fails too (broken pipe).
if [ "${status[1]}" -ne 0 ]; then
  no_bundle encrypt_failed "::warning::No encrypted bundle: age could not encrypt it."
fi
# A partial archive is dropped: age encrypts whatever tar wrote before failing.
if [ "${status[0]}" -ne 0 ]; then
  no_bundle archive_failed "::warning::No encrypted bundle: the archive could not be created."
fi
if [ ! -s "$out" ]; then
  no_bundle encrypt_failed "::warning::No encrypted bundle: age could not encrypt it."
fi

ready=true
{
  echo "bundle_ready=true"
  echo "bundle_reason=ok"
  echo "bundle_path=${out}"
} >> "$GITHUB_OUTPUT"
echo "Encrypted bundle created."
