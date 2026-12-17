package online

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secattest"
	"github.com/marmutapp/superbased-observer/internal/secfeed"
)

// realAttester is the daemon's Attester (cmd/observer's depsAttester)
// over the real verifier: test code only, so this package never links
// sigstore-go.
type realAttester struct{}

func (realAttester) Npm(body []byte, name, version, integrity string) (AttestOutcome, AttestOutcome) {
	r := secattest.VerifyNpm(body, name, version, integrity)
	return outcome(r.Provenance), outcome(r.Publish)
}

func (realAttester) PyPI(files []PyPIFile) AttestOutcome {
	var rs []secattest.Result
	for _, f := range files {
		rs = append(rs, secattest.VerifyPyPI(f.Body, f.Filename, f.SHA256))
	}
	return outcome(secattest.CombineFiles(rs))
}

func outcome(r secattest.Result) AttestOutcome {
	return AttestOutcome{State: policy.InstallProvenance(r.State), Repo: r.Repo, Builder: r.Builder}
}

// registryStandIn serves saved real answers of registry.npmjs.org and
// pypi.org (fetched 2026-12-15): sigstore 4.0.0 on npm and sigstore 4.6.0
// on PyPI carry real Sigstore bundles; left-pad and six carry none. tamper
// alters the npm tarball integrity and the PyPI file digests the way a
// swapped artifact would; delay holds the attestation documents back.
type registryStandIn struct {
	t      *testing.T
	tamper bool
	delay  time.Duration
}

func (s *registryStandIn) serve(w http.ResponseWriter, r *http.Request) {
	file := map[string]string{
		"/sigstore":                             "testdata/s8/npm-sigstore.json",
		"/left-pad":                             "testdata/s8/npm-left-pad.json",
		"/pypi/sigstore/json":                   "testdata/s8/pypi-sigstore.json",
		"/simple/sigstore/":                     "testdata/s8/pypi-simple-sigstore.json",
		"/pypi/six/json":                        "testdata/s8/pypi-six.json",
		"/simple/six/":                          "testdata/s8/pypi-simple-six.json",
		"/-/npm/v1/attestations/sigstore@4.0.0": "../../secattest/testdata/npm-sigstore-4.0.0.attestations.json",
		"/integrity/sigstore/4.6.0/sigstore-4.6.0.tar.gz/provenance":           "testdata/s8/pypi-prov-sigstore-4.6.0.tar.gz.json",
		"/integrity/sigstore/4.6.0/sigstore-4.6.0-py3-none-any.whl/provenance": "../../secattest/testdata/pypi-sigstore-4.6.0-py3-none-any.whl.provenance.json",
	}[r.URL.Path]
	if file == "" {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/-/npm/") || strings.HasPrefix(r.URL.Path, "/integrity/") {
		time.Sleep(s.delay)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		s.t.Fatal(err)
	}
	body := string(b)
	if s.tamper {
		// One character of each digest, as a substituted artifact would.
		body = strings.Replace(body, "sha512-Gw/FgHtr", "sha512-Hw/FgHtr", 1)
		body = strings.Replace(body, `"sha256":"df10bc2b`, `"sha256":"ef10bc2b`, 1)
		body = strings.Replace(body, `"sha256":"dc9a7bd0`, `"sha256":"ec9a7bd0`, 1)
	}
	_, _ = w.Write([]byte(body))
}

// ask runs one install check the way the daemon answers the hook: the
// service looks the names up, verifies within the ask's remaining wait,
// and Decide turns each answer into the check the rules and the surfaces
// read.
func ask(t *testing.T, svc *secfeed.Service, budget time.Duration, specs ...secfeed.InstallSpec) []policy.InstallCheck {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	answers := svc.Answer(ctx, secfeed.Scope{ProjectRoot: "/r"}, specs)
	var out []policy.InstallCheck
	for i, a := range answers {
		out = append(out, secfeed.Decide(secfeed.DecideInput{Spec: specs[i], Online: a, Now: time.Now()}))
	}
	return out
}

func newVerifyingService(t *testing.T, s *registryStandIn) *secfeed.Service {
	t.Helper()
	f := &fakeNet{osv: osvEcho(nil), reg: s.serve}
	c := newFake(t, f)
	c.provenance, c.attest = true, realAttester{}
	return secfeed.NewService(secfeed.ServiceOptions{
		Classify: func(secfeed.Scope) secfeed.Classifier { return func(secfeed.InstallSpec) bool { return true } },
		Lookup:   c.Lookup,
		Verify:   c.VerifyProvenance,
		Enabled:  func() bool { return true },
	})
}

// TestProvenanceVerifiedEndToEnd is lane S8's done-when, run over saved
// real registry answers and bundles served by a local stand-in (this
// environment reaches the registries, but a test must not depend on it).
func TestProvenanceVerifiedEndToEnd(t *testing.T) {
	specs := []secfeed.InstallSpec{
		secfeed.ParseSpec(secfeed.EcoNpm, "sigstore@4.0.0"),
		secfeed.ParseSpec(secfeed.EcoPyPI, "sigstore==4.6.0"),
		secfeed.ParseSpec(secfeed.EcoNpm, "left-pad@1.3.0"),
		secfeed.ParseSpec(secfeed.EcoPyPI, "six==1.17.0"),
		// Unpinned: the bundle names the version the registry resolved.
		secfeed.ParseSpec(secfeed.EcoNpm, "sigstore"),
	}
	t.Run("real artifacts verify and name the repository", func(t *testing.T) {
		got := ask(t, newVerifyingService(t, &registryStandIn{t: t}), 3*time.Second, specs...)
		want := []struct {
			prov  policy.InstallProvenance
			words string
		}{
			{policy.InstallProvenanceVerified, "Built from github.com/sigstore/sigstore-js by GitHub Actions, signature verified; npm publish record verified"},
			{policy.InstallProvenanceVerified, "Built from github.com/sigstore/sigstore-python by GitHub Actions, signature verified"},
			{policy.InstallProvenanceAbsent, "No build provenance published"},
			{policy.InstallProvenanceAbsent, "No build provenance published"},
			{policy.InstallProvenanceVerified, "Built from github.com/sigstore/sigstore-js by GitHub Actions, signature verified; npm publish record verified"},
		}
		for i, w := range want {
			if got[i].Provenance != w.prov || secfeed.ProvenanceWords(got[i]) != w.words {
				t.Errorf("%s: %q %q, want %q %q", specs[i].Spec, got[i].Provenance, secfeed.ProvenanceWords(got[i]), w.prov, w.words)
			}
		}
	})
	t.Run("altered artifacts read mismatch", func(t *testing.T) {
		got := ask(t, newVerifyingService(t, &registryStandIn{t: t, tamper: true}), 3*time.Second, specs[:2]...)
		for i, c := range got {
			if c.Provenance != policy.InstallProvenanceMismatch || c.ProvenanceRepo != "" || !strings.Contains(secfeed.ProvenanceWords(c), "S-758") {
				t.Errorf("%s: %+v", specs[i].Spec, c)
			}
		}
	})
	t.Run("out of time the state stays present, then the cache carries the result", func(t *testing.T) {
		svc := newVerifyingService(t, &registryStandIn{t: t, delay: 1200 * time.Millisecond})
		got := ask(t, svc, 900*time.Millisecond, specs[0])
		if got[0].Provenance != policy.InstallProvenancePresent {
			t.Fatalf("a check out of time read %q, want present", got[0].Provenance)
		}
		time.Sleep(2 * time.Second)
		got = ask(t, svc, 900*time.Millisecond, specs[0])
		if got[0].Provenance != policy.InstallProvenanceVerified || got[0].ProvenanceRepo != "github.com/sigstore/sigstore-js" {
			t.Fatalf("the next install read %+v, want the verified result from the cache", got[0])
		}
	})
}
