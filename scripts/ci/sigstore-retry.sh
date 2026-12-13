#!/usr/bin/env bash
# sigstore-retry.sh cosign <sign|attest|sign-blob|attest-blob> [args...]: run one keyless
# cosign signing command and, when it fails, run it again after each wait of
# SIGSTORE_RETRY_WAITS (seconds, default "30 60 120 240": five attempts over
# about seven and a half minutes). Every cosign sign, attest, sign-blob and
# attest-blob of the release, Agent Access and demo image workflows goes
# through it (tests/invariant/sigstore_retry_test.go, whose signing-call
# pattern names the same four verbs).
#
# Why (v1.49.2, D2-12): on 2026-12-11 the public Rekor v1 log refused uploads
# for a while. v1.49.1's observer-mcpgw and agentgateway images were signed,
# but one SBOM attestation of each failed ("giving up after 4 attempt(s)":
# cosign's own retries are seconds apart), and the attestations after it never
# ran. The outage came and went, so the same command a few minutes later
# would have passed.
#
# Each attempt is the whole command: a fresh Fulcio certificate, a fresh
# Rekor entry, a fresh push. A signature or attestation an earlier attempt
# left in the registry is harmless; verification needs one good one. When
# every attempt failed the script exits with the last attempt's status, so
# the step fails: nothing is published without its signature, and the job's
# rerun starts the signing over.
set -euo pipefail

usage() {
  echo "usage: sigstore-retry.sh cosign <sign|attest|sign-blob|attest-blob> [args...]" >&2
  exit 2
}
[ "$#" -ge 2 ] || usage
[ "$1" = cosign ] || usage
case "$2" in
  sign | attest | sign-blob | attest-blob) ;;
  *) usage ;;
esac

read -r -a waits <<< "${SIGSTORE_RETRY_WAITS-30 60 120 240}"
for w in "${waits[@]}"; do
  [[ "${w}" =~ ^[0-9]+$ ]] || {
    echo "sigstore-retry.sh: SIGSTORE_RETRY_WAITS: ${w} is not a number of seconds" >&2
    exit 2
  }
done

what="cosign $2"
n=0
while :; do
  n=$((n + 1))
  rc=0
  "$@" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    if [ "${n}" -gt 1 ]; then
      echo "::notice::${what} succeeded on attempt ${n}"
    fi
    exit 0
  fi
  if [ "${n}" -gt "${#waits[@]}" ]; then
    echo "::error::${what} failed ${n} time(s), last exit ${rc}. The step stops here, so nothing is published without its signature. Re-run the job once Sigstore answers (https://status.sigstore.dev)."
    exit "${rc}"
  fi
  echo "::warning::${what} failed (attempt ${n}, exit ${rc}); trying again in ${waits[n - 1]}s"
  sleep "${waits[n - 1]}"
done
