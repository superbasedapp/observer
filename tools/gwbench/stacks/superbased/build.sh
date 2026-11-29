#!/usr/bin/env bash
# build.sh: build observer-org from the repository at HEAD into
# $GWB_STATE/sbbin and record the commit, so a result names exactly what was
# measured. Usage: SB_REPO=<repo root> ./build.sh
source "$(dirname "$0")/../lib.sh"
: "${SB_REPO:=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)}"
out="$GWB_STATE/sbbin"
mkdir -p "$out"
( cd "$SB_REPO" && CGO_ENABLED=0 go build -o "$out/observer-org" ./cmd/observer-org )
sha=$(git -C "$SB_REPO" rev-parse HEAD)
dirty=$(git -C "$SB_REPO" status --porcelain --untracked-files=no | wc -l)
printf '{"commit":"%s","tracked_changes":%s,"go":"%s"}\n' "$sha" "$dirty" "$(go env GOVERSION)" > "$out/build.json"
echo "SB_BIN=$out ($(cat "$out/build.json"))"
