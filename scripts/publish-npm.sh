#!/usr/bin/env bash
# publish-npm.sh: .github/workflows/publish.yml's npm publish, one kind of
# package at a time.
#
#   scripts/publish-npm.sh <dir> <observer|sdk> <dist-tag>
#
# <dir> holds plan.tsv (one line per package, in publish order, dependencies
# first: name, version, tarball, kind) and the tarballs, already checked by
# scripts/publish-verify.sh. Every package of the kind is published with
#   npm publish <tarball> --access public --tag <dist-tag> --provenance
# through npm trusted publishing: npm exchanges the job's OIDC identity for a
# short-lived publish credential, so no token is involved.
#
# Re-runs are safe. A version npm already has with the same bytes is skipped.
# A version npm already has with DIFFERENT bytes:
#   observer  fails, and nothing after it is published: a release's packages
#             go out once, so different bytes mean this is not the release
#             npm already has;
#   sdk       is skipped with a warning: the SDK version line rides every
#             binary release, so this means the SDK sources changed without
#             the SDK version being raised. npm keeps what it has. A later
#             sdk package that names a skipped one as a peer dependency is
#             skipped too, with a warning, even when npm lacks its version:
#             published, it would be paired for good with a peer at that
#             version that is not the one it was built with (the apm add-on
#             @superbased/sdk-apm and its peer @superbased/sdk).
# Under `latest`, a version older than the current `latest` fails before it is
# published: a re-run of an old release never moves `latest` back.
# Appends a table to $GITHUB_STEP_SUMMARY when that is set.
#
# A failed publish is tried again, per package, after each wait of
# NPM_PUBLISH_RETRY_WAITS (seconds, default "30 120 300": four attempts over
# about eight minutes; v1.49.2 D2-12). --provenance signs through Sigstore
# (Fulcio, then the Rekor transparency log) before the upload, so an attempt
# that failed there published nothing, and a Rekor outage is the failure this
# is for. Between attempts the registry is asked again: the same bytes mean
# the publish went through after all, different bytes fail as above. A
# refusal no wait changes (npm error code E401, E403, E404, ENEEDAUTH or
# EOTP: no trusted publisher, no permission) is not retried. When every
# attempt failed the script fails, nothing after the package is published,
# and re-running the job resumes at it. One refusal is asked about again:
# npm's "cannot publish over" says the registry holds the version, so when
# npm view does not show it yet it is asked again after each wait of
# NPM_VIEW_LAG_WAITS (default "10 30 60"), and the same bytes count as
# published (v1.49.2 review NIT 2).
set -euo pipefail

[ $# -eq 3 ] || { echo "usage: scripts/publish-npm.sh <dir> <observer|sdk> <dist-tag>" >&2; exit 2; }
dir=$1 kind=$2 dist_tag=$3
case "${kind}" in
  observer|sdk) ;;
  *) echo "publish-npm.sh: kind ${kind}: want observer or sdk" >&2; exit 2 ;;
esac
[ -n "${dist_tag}" ] || { echo "publish-npm.sh: empty dist-tag" >&2; exit 2; }
cd "${dir}"
[ -f plan.tsv ] || { echo "::error::${dir} has no plan.tsv"; exit 1; }
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

integrity() {
  node -e 'process.stdout.write("sha512-" + require("crypto").createHash("sha512").update(require("fs").readFileSync(process.argv[1])).digest("base64"))' "$1"
}
# newer A B: A is a strictly newer version than B.
newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]; }

read -r -a waits <<< "${NPM_PUBLISH_RETRY_WAITS-30 120 300}"
for w in "${waits[@]}"; do
  [[ "${w}" =~ ^[0-9]+$ ]] || { echo "publish-npm.sh: NPM_PUBLISH_RETRY_WAITS: ${w} is not a number of seconds" >&2; exit 2; }
done
# How long to wait for npm view to show a version npm says it holds.
read -r -a view_waits <<< "${NPM_VIEW_LAG_WAITS-10 30 60}"
for w in "${view_waits[@]}"; do
  [[ "${w}" =~ ^[0-9]+$ ]] || { echo "publish-npm.sh: NPM_VIEW_LAG_WAITS: ${w} is not a number of seconds" >&2; exit 2; }
done
log=$(mktemp)
trap 'rm -f "${log}"' EXIT

# publish NAME VERSION FILE WANT: npm publish with the bounded retries above;
# 0 once the registry holds WANT for NAME@VERSION.
publish() {
  local name=$1 version=$2 file=$3 want=$4 attempt=0 rc have w
  while :; do
    attempt=$((attempt + 1))
    rc=0
    npm publish "${file}" --access public --tag "${dist_tag}" --provenance </dev/null 2>&1 | tee "${log}" || rc=$?
    [ "${rc}" -ne 0 ] || return 0
    have=$(npm view "${name}@${version}" dist.integrity 2>/dev/null </dev/null || true)
    if [ "${have}" = "${want}" ]; then
      echo "::notice::npm publish of ${name}@${version} exited ${rc}, but npm holds these exact bytes: published."
      return 0
    fi
    # npm refuses a version the registry already holds ("cannot publish
    # over"), and npm view can lag behind that: an earlier attempt landed
    # but exited non-zero, and the view still answered empty. Ask the view
    # again for a while before calling the refusal a failure.
    if [ -z "${have}" ] && grep -q 'cannot publish over' "${log}"; then
      for w in "${view_waits[@]}"; do
        echo "::notice::npm says ${name}@${version} is already published, but npm view does not show it yet; asking again in ${w}s."
        sleep "${w}"
        have=$(npm view "${name}@${version}" dist.integrity 2>/dev/null </dev/null || true)
        [ -z "${have}" ] || break
      done
      if [ "${have}" = "${want}" ]; then
        echo "::notice::npm publish of ${name}@${version} exited ${rc}, but npm holds these exact bytes: published."
        return 0
      fi
      if [ -z "${have}" ]; then
        echo "::error::npm says ${name}@${version} is already published, but npm view still does not show it. Nothing after it was published; re-run the job once npm view shows it (the same bytes are skipped)."
        return 1
      fi
    fi
    if [ -n "${have}" ]; then
      echo "::error::${name}@${version} is on npm with DIFFERENT bytes after a failed publish (npm ${have}, release ${want}). Nothing after it was published."
      return 1
    fi
    if grep -Eq 'code (E401|E403|E404|ENEEDAUTH|EOTP)\b' "${log}"; then
      echo "::error::npm refused ${name}@${version} (attempt ${attempt}); a retry cannot change that. Nothing after it was published."
      return 1
    fi
    if [ "${attempt}" -gt "${#waits[@]}" ]; then
      echo "::error::npm publish of ${name}@${version} failed ${attempt} time(s); nothing after it was published. Provenance is signed through Sigstore before the upload, so the failed attempts published nothing: re-run the job once Sigstore answers (status.sigstore.dev)."
      return 1
    fi
    echo "::warning::npm publish of ${name}@${version} failed (attempt ${attempt}, exit ${rc}); trying again in ${waits[attempt - 1]}s. Nothing was published: provenance is signed before the upload."
    sleep "${waits[attempt - 1]}"
  done
}

{
  echo "## npm: the ${kind} packages"
  echo ""
  echo "| Package | Version | Result |"
  echo "|---|---|---|"
} >> "${summary}"
# peers <tarball>: the peer dependency names of the package inside, one a line.
peers() {
  tar -xzOf "$1" package/package.json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{for(const n of Object.keys(JSON.parse(s).peerDependencies||{}))console.log(n)})'
}
# stale: the sdk packages skipped because npm has their version with
# different bytes, one a line.
stale=""
# The plan is read on fd 3, never stdin: npm reads stdin for an OTP prompt
# and would swallow the remaining lines.
while IFS=$'\t' read -r name version file k <&3; do
  [ "${k}" = "${kind}" ] || continue
  want=$(integrity "${file}")
  have=$(npm view "${name}@${version}" dist.integrity 2>/dev/null </dev/null || true)
  if [ -n "${have}" ]; then
    if [ "${have}" = "${want}" ]; then
      echo "::notice::${name}@${version} is already on npm with these exact bytes; skipped."
      echo "| \`${name}\` | ${version} | already on npm (same bytes) |" >> "${summary}"
      continue
    fi
    if [ "${kind}" = sdk ]; then
      echo "::warning::${name}@${version} is already on npm with DIFFERENT bytes (npm ${have}, release ${want}): the SDK sources changed without the SDK version being raised. npm keeps the version it has; raise the SDK version (sdk/python, sdk/typescript, sdk/typescript-apm, sdk/widget and sdk/go together) to publish the change."
      echo "| \`${name}\` | ${version} | NOT published: npm has different bytes for this version |" >> "${summary}"
      stale+="${name}"$'\n'
      continue
    fi
    echo "::error::${name}@${version} is already on npm with DIFFERENT bytes (npm ${have}, release ${want}). npm never replaces a version; nothing after it was published."
    exit 1
  fi
  if [ "${kind}" = sdk ] && [ -n "${stale}" ]; then
    held=""
    while IFS= read -r p; do
      if [ -n "${p}" ] && grep -Fqx -- "${p}" <<< "${stale}"; then held="${p}"; break; fi
    done < <(peers "${file}")
    if [ -n "${held}" ]; then
      echo "::warning::${name}@${version} is not published: its peer ${held}@${version} was skipped above (npm has different bytes for it), so ${name}@${version} would be paired with a ${held} it was not built with. Raise the SDK version to publish both."
      echo "| \`${name}\` | ${version} | NOT published: its peer \`${held}\` was not published at this version |" >> "${summary}"
      continue
    fi
  fi
  if [ "${dist_tag}" = latest ]; then
    current=$(npm view "${name}" dist-tags.latest 2>/dev/null </dev/null || true)
    if [ -n "${current}" ] && newer "${current}" "${version}"; then
      echo "::error::${name}: latest is ${current}, newer than ${version}; publishing ${version} under latest would move it back. Nothing after it was published."
      exit 1
    fi
  fi
  if ! publish "${name}" "${version}" "${file}" "${want}"; then
    echo "| \`${name}\` | ${version} | NOT published: see the log |" >> "${summary}"
    exit 1
  fi
  echo "| \`${name}\` | ${version} | published under \`${dist_tag}\` |" >> "${summary}"
done 3< plan.tsv
