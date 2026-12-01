#!/usr/bin/env bash
# stamp-plugin-npm-pin.sh — stamp the superbased Claude Code plugin's npm pin.
#
#   scripts/stamp-plugin-npm-pin.sh <tag>                         # from the npm registry
#   scripts/stamp-plugin-npm-pin.sh <tag> --from-tarballs <dir>   # from packed tarballs
#   scripts/stamp-plugin-npm-pin.sh <tag> --clear                 # version only, pins empty
#   scripts/stamp-plugin-npm-pin.sh <tag> --out <file>            # write elsewhere
#   scripts/stamp-plugin-npm-pin.sh <tag> --verify <pin file>     # pins == registry dist.integrity
#
# The plugin's cloud mode (lane CCP-A, internal/cloudsession plugin.go)
# installs the observer release its pin file names from the npm registry,
# and refuses the tarball unless its sha512 equals the pin: the registry's
# dist.integrity for that exact version of @superbased/observer-linux-<arch>
# (the Rail S npm install source, ledger CLOUDSESS-4).
#
# The pin can only be known once the platform packages are packed, so it is
# stamped AFTER the version:
#
#   * scripts/sync-npm-version.sh runs this with --clear when the version
#     changes (the old pins are for another release; empty pins keep cloud
#     mode silent rather than installing the wrong thing);
#   * the npm-release `publish` job runs it with --from-tarballs on the
#     exact tarballs the public publish.yml then publishes (npm keeps a
#     published tarball byte for byte, so dist.integrity is their sha512),
#     and attaches the result as the `plugin-npm-pin` artifact;
#   * before assembling the public superbasedapp/plugins tree the operator
#     runs it (from that artifact's tarballs, or from the registry once the
#     packages are published) and commits plugins/claude-code/superbased/cloud/pin.env;
#     scripts/assemble-plugins-repo.sh refuses a pin file whose version is
#     not the release or whose pins are empty.
#
# The file is parsed by the launcher and installer (KEY=value, values in
# [0-9A-Za-z.+-]), never sourced. Its header is the one
# internal/cloudsession.PinFileHeader returns; plugins/plugingen's tests pin
# the two equal.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PIN_FILE="$REPO_ROOT/plugins/claude-code/superbased/cloud/pin.env"
REGISTRY="https://registry.npmjs.org"

die() { echo "stamp-plugin-npm-pin: $*" >&2; exit 1; }

[ "$#" -ge 1 ] || die "usage: $0 <tag> [--from-tarballs <dir> | --clear | --verify <pin file>] [--out <file>]"
RAW_VERSION="$1"
shift
# One owner of the version grammar: the release stamp's strict SemVer gate.
VERSION="$("$REPO_ROOT/scripts/sync-npm-version.sh" --validate-only "$RAW_VERSION")"

MODE=registry
TARBALLS=""
VERIFY_FILE=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --from-tarballs) [ "$#" -ge 2 ] || die "--from-tarballs needs a directory"; MODE=tarballs; TARBALLS="$2"; shift 2 ;;
    --clear) MODE=clear; shift ;;
    --verify) [ "$#" -ge 2 ] || die "--verify needs a pin file"; MODE=verify; VERIFY_FILE="$2"; shift 2 ;;
    --out) [ "$#" -ge 2 ] || die "--out needs a file"; PIN_FILE="$2"; shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done

sha512_of() { # sha512_of <file> -> hex
  if command -v sha512sum >/dev/null 2>&1; then
    sha512sum "$1" | awk '{ print $1 }'
  else
    shasum -a 512 "$1" | awk '{ print $1 }'
  fi
}

pin_for() { # pin_for <arch> -> 128-hex sha512
  local arch="$1" pkg="observer-linux-$1"
  case "$MODE" in
    clear) echo "" ;;
    tarballs)
      local tgz="$TARBALLS/superbased-$pkg-$VERSION.tgz"
      [ -f "$tgz" ] || die "no $tgz (npm pack names @superbased/$pkg@$VERSION so)"
      sha512_of "$tgz"
      ;;
    registry|verify)
      local meta
      meta="$(curl --proto '=https' --tlsv1.2 -fsSL "$REGISTRY/@superbased%2F$pkg/$VERSION")" \
        || die "cannot read @superbased/$pkg@$VERSION from $REGISTRY (published yet?)"
      printf '%s' "$meta" | node -e '
const [name, version, tarball] = process.argv.slice(1);
let raw = "";
process.stdin.on("data", (c) => (raw += c));
process.stdin.on("end", () => {
  const d = JSON.parse(raw);
  if (d.name !== name || d.version !== version) throw new Error(`metadata is for ${d.name}@${d.version}`);
  if (!d.dist || d.dist.tarball !== tarball) throw new Error(`dist.tarball ${d.dist && d.dist.tarball} is not ${tarball}`);
  const m = /^sha512-([A-Za-z0-9+/]+={0,2})$/.exec(d.dist.integrity || "");
  if (!m) throw new Error(`dist.integrity ${d.dist.integrity} is not one sha512`);
  const hex = Buffer.from(m[1], "base64").toString("hex");
  if (hex.length !== 128) throw new Error("dist.integrity is not a 64-byte sha512");
  process.stdout.write(hex + "\n");
});' "@superbased/$pkg" "$VERSION" "$REGISTRY/@superbased/$pkg/-/$pkg-$VERSION.tgz"
      ;;
  esac
}

X64="$(pin_for x64)"
ARM64="$(pin_for arm64)"
for h in "$X64" "$ARM64"; do
  [ -z "$h" ] || printf '%s' "$h" | grep -Eqx '[0-9a-f]{128}' || die "not a sha512 hex: $h"
done

if [ "$MODE" = verify ]; then
  # --verify <pin file>: the committed pins must equal the registry's
  # dist.integrity for this exact version (the release assembly's check,
  # scripts/assemble-plugins-repo.sh).
  [ -f "$VERIFY_FILE" ] || die "no pin file $VERIFY_FILE"
  have_x64="$(sed -n 's/^NPM_SHA512_X64=\([0-9a-f]*\)$/\1/p' "$VERIFY_FILE" | head -n 1)"
  have_arm64="$(sed -n 's/^NPM_SHA512_ARM64=\([0-9a-f]*\)$/\1/p' "$VERIFY_FILE" | head -n 1)"
  [ "$have_x64" = "$X64" ] || die "the x64 pin is not the registry's dist.integrity for @superbased/observer-linux-x64@$VERSION"
  [ "$have_arm64" = "$ARM64" ] || die "the arm64 pin is not the registry's dist.integrity for @superbased/observer-linux-arm64@$VERSION"
  echo "verified ${VERIFY_FILE#"$REPO_ROOT"/} against $REGISTRY for $VERSION"
  exit 0
fi

mkdir -p "$(dirname "$PIN_FILE")"
tmp="$(mktemp "$(dirname "$PIN_FILE")/.pin.env.XXXXXX")"
# CAPS: what the release built from this tree can do ("+"-separated; relay =
# it carries the relay shipper). internal/cloudsession.PluginPinCaps is the
# owner; plugingen's tests pin this script to it.
cat >"$tmp" <<EOF
# SuperBased Observer: the observer the superbased plugin installs in a Claude
# Code cloud session. VERSION is the release; each NPM_SHA512_* is the sha512
# (hex) of that version's @superbased/observer-linux-<arch> npm tarball, its
# dist.integrity; CAPS is what that release can do (relay: the relay shipper).
# Stamped at release, never by hand: scripts/sync-npm-version.sh sets VERSION
# and clears the pins, scripts/stamp-plugin-npm-pin.sh fills them.
VERSION=$VERSION
NPM_SHA512_X64=$X64
NPM_SHA512_ARM64=$ARM64
CAPS=relay
EOF
chmod 0644 "$tmp"
mv -f "$tmp" "$PIN_FILE"
echo "stamped ${PIN_FILE#"$REPO_ROOT"/} → $VERSION ($MODE)"
