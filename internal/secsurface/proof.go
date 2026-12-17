package secsurface

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
)

// Method is how a person proves they own a domain.
type Method string

// The proof methods.
const (
	// MethodDNS: a TXT record at _superbased-verify.<domain>. It proves the
	// domain and every name under it, and sends nothing to the domain's
	// hosts.
	MethodDNS Method = "dns"
	// MethodFile: the file /.well-known/superbased-verify.txt served by the
	// domain name itself. It proves that one name only, and the proof is
	// one GET (HTTPS, then plain HTTP) to that name.
	MethodFile Method = "file"
)

// Valid reports whether m is a known method.
func (m Method) Valid() bool { return m == MethodDNS || m == MethodFile }

// The proof's fixed names.
const (
	// TXTLabel is the label the TXT record sits under.
	TXTLabel = "_superbased-verify"
	// WellKnownPath is the file proof's path.
	WellKnownPath = "/.well-known/superbased-verify.txt"
	// proofPrefix starts the value the record or file must carry.
	proofPrefix = "superbased-verify="
	// TokenBytes is how much randomness a token holds.
	TokenBytes = 16
	// MaxProofBody is the most of the proof file that is read.
	MaxProofBody = 1024
)

// NewToken makes a proof token from TokenBytes of randomness the caller
// reads (crypto/rand).
func NewToken(random []byte) (string, error) {
	if len(random) < TokenBytes {
		return "", errors.New("secsurface.NewToken: not enough randomness")
	}
	return hex.EncodeToString(random[:TokenBytes]), nil
}

// TXTName is where the TXT record goes.
func TXTName(domain string) string { return TXTLabel + "." + domain }

// ProofValue is the exact value the TXT record or the file must carry.
func ProofValue(token string) string { return proofPrefix + token }

// TXTProves reports whether one of the TXT records carries the token.
func TXTProves(records []string, token string) bool {
	if token == "" {
		return false
	}
	want := ProofValue(token)
	for _, r := range records {
		if strings.TrimSpace(r) == want {
			return true
		}
	}
	return false
}

// FileProves reports whether the proof file's first non-empty line carries
// the token. Only MaxProofBody bytes are ever read.
func FileProves(body []byte, token string) bool {
	if token == "" {
		return false
	}
	if len(body) > MaxProofBody {
		body = body[:MaxProofBody]
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		return line == ProofValue(token)
	}
	return false
}

// Covers reports whether a proof of domain by m covers host: the DNS proof
// covers the domain and every name under it, the file proof only the name
// that served it.
func Covers(m Method, domain, host string) bool {
	switch m {
	case MethodDNS:
		return InDomain(host, domain)
	case MethodFile:
		return host == domain
	default:
		return false
	}
}
