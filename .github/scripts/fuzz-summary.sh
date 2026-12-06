#!/usr/bin/env bash
# Write the job summary for a fuzz run that did not succeed.
#
# The summary is public. Step results are matched against fixed lists and
# mapped to fixed sentences; no step output is copied into it.
set -euo pipefail
export LC_ALL=C

: "${GITHUB_STEP_SUMMARY:?}"

[[ "${FUZZ_FAMILY:-}" =~ ^[a-z0-9-]+$ ]] || { echo "::error::FUZZ_FAMILY is not a crate family name"; exit 1; }
[[ "${FUZZ_TARGET:-}" =~ ^[a-z0-9_]+$ ]] || { echo "::error::FUZZ_TARGET is not a fuzz target name"; exit 1; }

if [ "${FUZZ_ABNORMAL:-}" = "true" ]; then
  run_line="The fuzz run ended abnormally: the fuzzer exited with an error or left something in its artifact directory."
elif [ "${FUZZ_OUTCOME:-}" = "cancelled" ]; then
  run_line="The fuzz run was cancelled before it finished."
else
  run_line="The fuzz step failed or timed out without reporting a result."
fi

if [ "${BUNDLE_READY:-}" = "true" ] && [ "${UPLOAD_OUTCOME:-}" = "success" ]; then
  kept_line="An age-encrypted bundle of what the run left (the fuzzer log, the artifact directory, or both) was uploaded as a workflow artifact. Only the holder of the age identity matching FUZZ_CRASH_AGE_RECIPIENT can decrypt it."
else
  hint=""
  case "${BUNDLE_REASON:-}" in
    no_recipient)
      why="the repository variable FUZZ_CRASH_AGE_RECIPIENT is not set"
      hint=" To keep one from future runs, set that variable to an age X25519 public key (age1...) whose identity you hold."
      ;;
    bad_recipient)
      why="FUZZ_CRASH_AGE_RECIPIENT is not an age X25519 recipient"
      hint=" Set that variable to an age X25519 public key (age1...) whose identity you hold."
      ;;
    nothing_to_bundle) why="the run left no log or artifact" ;;
    age_unavailable) why="age could not be installed on the runner" ;;
    archive_failed) why="the archive could not be created" ;;
    encrypt_failed) why="age could not encrypt the bundle (check FUZZ_CRASH_AGE_RECIPIENT)" ;;
    ok) why="the encrypted bundle could not be uploaded" ;;
    *) why="the bundle step did not finish" ;;
  esac
  kept_line="No reproducer was kept: ${why}.${hint} To investigate this run, run the target locally."
fi

{
  echo "### Fuzz ${FUZZ_FAMILY}/${FUZZ_TARGET}"
  echo
  echo "$run_line"
  echo
  echo "$kept_line"
  echo
  if [ "${FUZZ_SELF_TEST:-false}" = "true" ]; then
    echo "This was a self-test dispatch: the log and the artifact are fixed dummy data, not fuzz output."
    echo
  fi
  echo "Fuzzer output is withheld from the job log because this repository is public. Handle findings privately as described in SECURITY.md; do not post fuzz inputs, crash files, panic messages or backtraces in public issues or pull requests."
} >> "$GITHUB_STEP_SUMMARY"
