package netx

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
)

func clients(pool *x509.CertPool, debug bool) {
	// ruleid: go.tls-verify-off
	a := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	cfg := &tls.Config{}
	// ruleid: go.tls-verify-off
	cfg.InsecureSkipVerify = true
	// ok: go.tls-verify-off
	b := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	// ok: go.tls-verify-off
	c := &tls.Config{InsecureSkipVerify: false}
	_, _, _ = a, b, c
}

// The false-positive shapes of the 1.1.0 rule: an explicit opt-in flag
// and test code.
func optIn(insecure bool) *tls.Config {
	cfg := &tls.Config{}
	if insecure {
		// ok: go.tls-verify-off
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

func TestSelfSigned(t *testing.T) {
	// ok: go.tls-verify-off
	_ = &tls.Config{InsecureSkipVerify: true}
}

// Lane SEC-G4 audit finding 2: only a flag- or config-named condition is an
// opt-in; an error branch still matches.
func fallback(err error, opts struct{ SkipVerify bool }) *tls.Config {
	cfg := &tls.Config{}
	if err != nil {
		// ruleid: go.tls-verify-off
		cfg.InsecureSkipVerify = true
	}
	if opts.SkipVerify {
		// ok: go.tls-verify-off
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

// A peer on this machine: the traffic never crosses a network.
func localPeer(addr string) *tls.Config {
	if isLoopbackAddr(addr) {
		// ok: go.tls-verify-off
		return &tls.Config{InsecureSkipVerify: true}
	}
	return &tls.Config{}
}

// A verification callback of its own replaces the built-in check.
func pinned(pin []byte) *tls.Config {
	// ok: go.tls-verify-off
	return &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: matchPin(pin)}
}

func withIntermediates(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	// ok: go.tls-verify-off
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = verifyChain(cfg)
	return cfg
}

func pinnedLater(pin []byte) *tls.Config {
	// ok: go.tls-verify-off
	cfg := &tls.Config{InsecureSkipVerify: true}
	cfg.VerifyPeerCertificate = matchPin(pin)
	return cfg
}

// The callback is set on another config, so this one is left unverified.
func twoConfigs(pin []byte) (*tls.Config, *tls.Config) {
	checked := &tls.Config{}
	// ruleid: go.tls-verify-off
	open := &tls.Config{InsecureSkipVerify: true}
	checked.VerifyPeerCertificate = matchPin(pin)
	return checked, open
}

func mixed(a, b *tls.Config) {
	// ruleid: go.tls-verify-off
	a.InsecureSkipVerify = true
	b.VerifyConnection = verifyChain(b)
}

// A transport declared as the insecure alternative: the caller picks it
// only when a setting asks for it.
var insecureTransport = &http.Transport{
	// ok: go.tls-verify-off
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}

// The same declaration under a plain name is used as it stands.
var sharedTransport = &http.Transport{
	// ruleid: go.tls-verify-off
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}
