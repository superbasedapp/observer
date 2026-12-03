package signerd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// build.go: which build a signer runs (release v1.48.0 fix 1, decision
// L-452). Both signers run a binary extracted from the observer-cloud image
// by hand at a roll (docs/saas-platform-control-plane-runbook.md section 5),
// so a roll that forgot the step left the 2026-11-16 signer refusing every
// availability body the newer worker composed, and the console said only
// "signing failed (sign)". A signer now answers {"op":"build"} with its
// build; the worker compares it with its own and the cloud kit compares it
// with the image being rolled.
//
// The identity is the SHA-256 of the running executable: the worker runs
// /usr/local/bin/observer-cloud inside the image and the signers run a byte
// copy of that file (extract-signer.sh), so one image gives one digest. The
// version string (-X main.version) is carried for people to read; it is not
// unique between train builds, so it is never compared.

// Build is a binary's identity: its version string and the SHA-256 of the
// executable, lowercase hex.
type Build struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// ErrBuildUnreported means the signer answered the build request as an
// unknown operation: it predates build reporting, so it is older than every
// build that asks.
var ErrBuildUnreported = errors.New("signerd: the signer does not report its build (it predates build reporting)")

// SelfBuild is the running executable's build: version as given, and the
// SHA-256 of the running executable. It reads /proc/self/exe where there is
// one, which is the running file even after install-signers.sh replaced the
// path under a signer nobody restarted; elsewhere the file os.Executable
// names. A signer computes it once, at start.
func SelfBuild(version string) (Build, error) {
	path := "/proc/self/exe"
	if _, err := os.Stat(path); err != nil {
		if path, err = os.Executable(); err != nil {
			return Build{Version: version}, fmt.Errorf("signerd.SelfBuild: %w", err)
		}
	}
	sum, err := FileSHA256(path)
	if err != nil {
		return Build{Version: version}, fmt.Errorf("signerd.SelfBuild: %w", err)
	}
	return Build{Version: version, SHA256: sum}, nil
}

// FileSHA256 is the lowercase hex SHA-256 of the file at path.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the running executable's own path
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Known reports whether b names a digest (a well-formed SHA-256).
func (b Build) Known() bool {
	if len(b.SHA256) != 64 || strings.ToLower(b.SHA256) != b.SHA256 {
		return false
	}
	_, err := hex.DecodeString(b.SHA256)
	return err == nil
}

// Same reports whether a and b are the same build: both digests known and
// equal. An unknown digest is never the same as anything.
func (b Build) Same(o Build) bool { return b.Known() && o.Known() && b.SHA256 == o.SHA256 }

// String is the build for a person: "<version> (<first 12 of the digest>)",
// "unknown" parts where absent.
func (b Build) String() string {
	v := safeToken(b.Version, 64)
	if v == "" {
		v = "unknown"
	}
	d := "digest unknown"
	if b.Known() {
		d = b.SHA256[:12]
	}
	return v + " (" + d + ")"
}

// checked is b as it may leave this process: a version of at most 64 safe
// characters and a digest only when well-formed.
func (b Build) checked() Build {
	out := Build{Version: safeToken(b.Version, 64)}
	if b.Known() {
		out.SHA256 = b.SHA256
	}
	return out
}

// safeToken keeps the characters [A-Za-z0-9._:+-] of s, at most n of them.
func safeToken(s string, n int) string {
	var sb strings.Builder
	for _, r := range s {
		if sb.Len() >= n {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == ':', r == '+', r == '-':
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
