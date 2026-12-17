package online

import (
	"context"
	"net/http"
	"net/url"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfeed"
)

// maxAttestBytes caps one attestation document (npm's for a version is
// about 14 KB, PyPI's for a file about 10 KB).
const maxAttestBytes = 1 << 20

// AttestOutcome is one verification's outcome as the client records it.
// State is "verified", "mismatch" or "unknown" (policy's provenance
// vocabulary); Repo and Builder are set for a verified provenance.
type AttestOutcome struct {
	State   policy.InstallProvenance
	Repo    string
	Builder string
}

// PyPIFile is one PyPI file's provenance document and the digest it must
// cover.
type PyPIFile struct {
	Body     []byte
	Filename string
	SHA256   string
}

// Attester verifies attestation bundles: the daemon injects
// internal/secattest. It does no I/O.
type Attester interface {
	// Npm verifies npm's attestations document for name@version against
	// the tarball integrity: the SLSA provenance and the registry's
	// publish record (State "" when the document has none).
	Npm(body []byte, name, version, integrity string) (prov, publish AttestOutcome)
	// PyPI verifies the provenance documents of one version's files and
	// folds them into one outcome.
	PyPI(files []PyPIFile) AttestOutcome
}

// VerifyProvenance verifies the attestations of answers whose state is
// present and that name them (lane S8): it fetches each document from the
// registry that serves it (registry.npmjs.org, pypi.org: hosts this lane
// already allows, under their own back-off keys so a 429 there never cools
// a verdict request) and hands the bytes to the injected Attester. An
// answer whose documents could not be fetched keeps its present state; it
// never fails or changes the verdict. Answers come back in order.
func (c *Client) VerifyProvenance(ctx context.Context, answers []secfeed.OnlineAnswer) []secfeed.OnlineAnswer {
	out := append([]secfeed.OnlineAnswer(nil), answers...)
	if c.attest == nil {
		return out
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrent)
	for i := range out {
		a := &out[i]
		if a.Status != secfeed.OnlineAnswered || a.Provenance != policy.InstallProvenancePresent || len(a.Attest) == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			c.verifyOne(ctx, a)
		}()
	}
	wg.Wait()
	return out
}

// verifyOne verifies one answer in place.
func (c *Client) verifyOne(ctx context.Context, a *secfeed.OnlineAnswer) {
	switch a.Eco {
	case secfeed.EcoNpm:
		ref := a.Attest[0]
		body, ok := c.fetchAttest(ctx, ref.URL, "registry.npmjs.org/attest")
		if !ok {
			return
		}
		// The bundle names the version the registry resolved, which an
		// unpinned install does not carry itself.
		prov, pub := c.attest.Npm(body, a.Name, ref.Artifact, ref.Digest)
		if prov.State == "" {
			return
		}
		a.Provenance, a.ProvenanceRepo, a.ProvenanceBuilder = prov.State, prov.Repo, prov.Builder
		a.ProvenancePublish = string(pub.State)
		if pub.State == policy.InstallProvenanceMismatch {
			// Either signature failing is a mismatch of the version.
			a.Provenance, a.ProvenanceRepo, a.ProvenanceBuilder = policy.InstallProvenanceMismatch, "", ""
		}
	case secfeed.EcoPyPI:
		var files []PyPIFile
		for _, ref := range a.Attest {
			if body, ok := c.fetchAttest(ctx, ref.URL, "pypi.org/integrity"); ok {
				files = append(files, PyPIFile{Body: body, Filename: ref.Artifact, SHA256: ref.Digest})
			}
		}
		if len(files) == 0 {
			return
		}
		o := c.attest.PyPI(files)
		if o.State == "" {
			return
		}
		a.Provenance, a.ProvenanceRepo, a.ProvenanceBuilder = o.State, o.Repo, o.Builder
	}
}

// fetchAttest reads one attestation document; false on any failure.
func (c *Client) fetchAttest(ctx context.Context, raw, backoffKey string) ([]byte, bool) {
	if _, err := url.Parse(raw); err != nil {
		return nil, false
	}
	b, status, _, err := c.doKeyed(ctx, backoffKey, http.MethodGet, raw, nil, maxAttestBytes, "application/json", "")
	return b, err == nil && status == http.StatusOK
}
