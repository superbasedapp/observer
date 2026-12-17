#!/usr/bin/env bash
# opengrep-pins-verify.sh - the full online keyless verification of every
# compiled Opengrep pin (lane S1a). For each release asset pinned in
# internal/secengine/pins.go at the tested version it downloads the asset,
# its .sig and .cert, and runs `scripts/secengine verify` (the offline
# pre-check, then `cosign verify-blob` against Rekor with the identity and
# issuer pinned, with the release pipeline's pinned cosign), then requires
# the verified sha256 and size to be the compiled pin's.
#
#   scripts/ci/opengrep-pins-verify.sh [VERSION]
#
# Linux amd64 only (the pinned cosign build). Needs network access to
# github.com and Sigstore (tuf-repo-cdn.sigstore.dev, rekor.sigstore.dev).
set -euo pipefail

version=${1:-2.1.0}
cosign_url=https://github.com/sigstore/cosign/releases/download/v2.6.5/cosign-linux-amd64
cosign_sha=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
pins=internal/secengine/pins.go
work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/opengrep-pins.XXXXXX")
trap 'rm -rf "$work"' EXIT

curl -sSfL --retry 3 -o "$work/cosign" "$cosign_url"
echo "$cosign_sha  $work/cosign" | sha256sum -c -
chmod +x "$work/cosign"
go build -o "$work/secengine" ./scripts/secengine

fail=0
while read -r asset os arch; do
	base="https://github.com/opengrep/opengrep/releases/download/v$version/$asset"
	for s in "" .sig .cert; do
		curl -sSfL --retry 3 -o "$work/$asset$s" "$base$s"
	done
	echo "== $asset ($os/$arch)"
	if ! "$work/secengine" verify -asset "$work/$asset" -sig "$work/$asset.sig" -cert "$work/$asset.cert" \
		-cosign "$work/cosign" -version "$version" -os "$os" -arch "$arch" >"$work/$asset.json"; then
		echo "FAIL: $asset did not verify"
		fail=1
		continue
	fi
	cat "$work/$asset.json"
	sha=$(sed -n 's/.*"sha256": *"\([0-9a-f]*\)".*/\1/p' "$work/$asset.json")
	size=$(sed -n 's/.*"size_bytes": *\([0-9]*\).*/\1/p' "$work/$asset.json")
	line=$(grep -F "Asset: \"$asset\"" "$pins" | grep -F "Version: TestedVersion" || true)
	if [ -z "$line" ] || ! grep -qF "SHA256: \"$sha\"" <<<"$line"; then
		echo "FAIL: the verified sha256 $sha of $asset is not its compiled pin"
		fail=1
	fi
	if [ -z "$size" ] || ! grep -qF "SizeBytes: $size," <<<"${line//_/}"; then
		echo "FAIL: the verified size $size of $asset is not its compiled pin"
		fail=1
	fi
done <<'EOF'
opengrep_linux_x86 linux amd64
opengrep_linux_aarch64 linux arm64
opengrep_osx_x86 darwin amd64
opengrep_osx_arm64 darwin arm64
opengrep_windows_x86.zip windows amd64
EOF
[ "$fail" = 0 ] || exit 1
echo "PASS: all five Opengrep $version pins verified online against Rekor"
