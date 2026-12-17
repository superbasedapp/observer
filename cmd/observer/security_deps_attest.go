//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secattest"
	"github.com/marmutapp/superbased-observer/internal/secfeed/online"
)

// depsAttester is the install gate's attestation verifier (lane S8):
// internal/secattest behind the public client's Attester seam, so the
// online lane and the org relay never link the Sigstore verifier.
type depsAttester struct{}

// Npm implements online.Attester.
func (depsAttester) Npm(body []byte, name, version, integrity string) (online.AttestOutcome, online.AttestOutcome) {
	r := secattest.VerifyNpm(body, name, version, integrity)
	return attestOutcome(r.Provenance), attestOutcome(r.Publish)
}

// PyPI implements online.Attester.
func (depsAttester) PyPI(files []online.PyPIFile) online.AttestOutcome {
	rs := make([]secattest.Result, 0, len(files))
	for _, f := range files {
		rs = append(rs, secattest.VerifyPyPI(f.Body, f.Filename, f.SHA256))
	}
	return attestOutcome(secattest.CombineFiles(rs))
}

// attestOutcome maps a verifier result onto the client's vocabulary.
func attestOutcome(r secattest.Result) online.AttestOutcome {
	return online.AttestOutcome{State: policy.InstallProvenance(r.State), Repo: r.Repo, Builder: r.Builder}
}
