package secattest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Real bundles saved from registry.npmjs.org and pypi.org (2026-12-15):
// npm sigstore@4.0.0 and PyPI sigstore 4.6.0's wheel. Every case runs with
// no network: verification reads only the bundle and the embedded root.
const (
	npmIntegrity = "sha512-Gw/FgHtrLM9WP8P5lLcSGh9OQcrTruWCELAiS48ik1QbL0cH+dfjomiRTUE9zzz+D1N6rOLkwXUvVmXZAsNE0Q=="
	// npmAltered is the same length with one byte changed.
	npmAltered = "sha512-Hw/FgHtrLM9WP8P5lLcSGh9OQcrTruWCELAiS48ik1QbL0cH+dfjomiRTUE9zzz+D1N6rOLkwXUvVmXZAsNE0Q=="
	pypiFile   = "sigstore-4.6.0-py3-none-any.whl"
	pypiSHA    = "df10bc2b87b821df0922405377305b875894e6ce6007175b3eddb3bcc9b23cfa"
	pypiAlt    = "ef10bc2b87b821df0922405377305b875894e6ce6007175b3eddb3bcc9b23cfa"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyRealBundles(t *testing.T) {
	npm := read(t, "npm-sigstore-4.0.0.attestations.json")
	pypi := read(t, "pypi-sigstore-4.6.0-py3-none-any.whl.provenance.json")

	got := VerifyNpm(npm, "sigstore", "4.0.0", npmIntegrity)
	if got.Provenance != (Result{State: Verified, Repo: "github.com/sigstore/sigstore-js", Builder: "GitHub Actions"}) {
		t.Fatalf("npm provenance = %+v", got.Provenance)
	}
	if got.Publish.State != Verified {
		t.Fatalf("npm publish record = %+v", got.Publish)
	}

	alt := VerifyNpm(npm, "sigstore", "4.0.0", npmAltered)
	if alt.Provenance.State != Mismatch || alt.Publish.State != Mismatch {
		t.Fatalf("npm altered tarball = %+v", alt)
	}
	if other := VerifyNpm(npm, "sigstorx", "4.0.0", npmIntegrity); other.Provenance.State != Mismatch {
		t.Fatalf("npm bundle for another package = %+v", other.Provenance)
	}

	p := VerifyPyPI(pypi, pypiFile, pypiSHA)
	if p != (Result{State: Verified, Repo: "github.com/sigstore/sigstore-python", Builder: "GitHub Actions"}) {
		t.Fatalf("pypi = %+v", p)
	}
	if p := VerifyPyPI(pypi, pypiFile, pypiAlt); p.State != Mismatch {
		t.Fatalf("pypi altered file = %+v", p)
	}
	// A publisher PyPI recorded that is not the certificate's repository.
	forged := []byte(strings.Replace(string(pypi), `"repository":"sigstore/sigstore-python"`, `"repository":"someone/else"`, 1))
	if p := VerifyPyPI(forged, pypiFile, pypiSHA); p.State != Mismatch || p.Reason != ReasonPublisher {
		t.Fatalf("pypi other publisher = %+v", p)
	}
}

// TestNewerKeyReadsUnknown: a bundle from a log or key the embedded root
// does not list reads unknown, never mismatch.
func TestNewerKeyReadsUnknown(t *testing.T) {
	npm := read(t, "npm-sigstore-4.0.0.attestations.json")
	var rootDoc map[string]any
	if err := json.Unmarshal(trustedRootJSON, &rootDoc); err != nil {
		t.Fatal(err)
	}
	var kept []any
	for _, l := range rootDoc["tlogs"].([]any) {
		if !strings.Contains(l.(map[string]any)["baseUrl"].(string), "//rekor.sigstore.dev") {
			kept = append(kept, l)
		}
	}
	rootDoc["tlogs"] = kept
	oldRoot, _ := json.Marshal(rootDoc)
	oldKeys := []byte(`{"keys":[{"expires":"2025-01-29T00:00:00.000Z","keyid":"SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA","keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1Olb3zMAFFxXKHiIkQO5cJ3Yhl5i6UPp+IhuteBJbuHcA5UogKo0EWtlWwW6KSaKoTNEYL7JlCQiVnkhBktUgg=="}]}`)

	tm, err := parseTrust(oldRoot, oldKeys)
	if err != nil {
		t.Fatal(err)
	}
	saved := trusted
	t.Cleanup(func() { trusted = saved })
	trusted = func() (*trust, error) { return tm, nil }

	got := VerifyNpm(npm, "sigstore", "4.0.0", npmIntegrity)
	if got.Provenance.State != Unknown || got.Provenance.Reason != ReasonUnknownLog {
		t.Fatalf("provenance in a log the root lacks = %+v", got.Provenance)
	}
	if got.Publish.State != Unknown || got.Publish.Reason != ReasonUnknownKey {
		t.Fatalf("publish record under a key the root lacks = %+v", got.Publish)
	}
}
