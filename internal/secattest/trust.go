package secattest

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/signature"

	_ "embed"
)

// trustedRootJSON is the Sigstore public-good trusted root, fetched through
// TUF by scripts/secattestroot at release time.
//
//go:embed trusted_root.json
var trustedRootJSON []byte

// npmKeysJSON is npm's published signing keys document
// (registry.npmjs.org/-/npm/v1/keys), fetched by the same script.
//
//go:embed npm_keys.json
var npmKeysJSON []byte

var errUnknownKey = errors.New("secattest: unknown key")

// trust is the parsed embedded trust material.
type trust struct {
	root    *root.TrustedRoot
	npmKeys map[string]root.TimeConstrainedVerifier
}

// trusted parses the embedded material once.
var trusted = sync.OnceValues(func() (*trust, error) {
	return parseTrust(trustedRootJSON, npmKeysJSON)
})

// parseTrust parses a trusted root and an npm keys document.
func parseTrust(rootJSON, keysJSON []byte) (*trust, error) {
	tr, err := root.NewTrustedRootFromJSON(rootJSON)
	if err != nil {
		return nil, err
	}
	keys, err := parseNpmKeys(keysJSON)
	if err != nil {
		return nil, err
	}
	return &trust{root: tr, npmKeys: keys}, nil
}

// parseNpmKeys reads npm's keys document: each ECDSA P-256 key by its key
// id, valid until its expiry (none: still valid).
func parseNpmKeys(raw []byte) (map[string]root.TimeConstrainedVerifier, error) {
	var doc struct {
		Keys []struct {
			Expires *string `json:"expires"`
			KeyID   string  `json:"keyid"`
			KeyType string  `json:"keytype"`
			Key     string  `json:"key"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := map[string]root.TimeConstrainedVerifier{}
	for _, k := range doc.Keys {
		if k.KeyType != "ecdsa-sha2-nistp256" || k.KeyID == "" {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(k.Key)
		if err != nil {
			return nil, err
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, err
		}
		v, err := signature.LoadDefaultVerifier(pub)
		if err != nil {
			return nil, err
		}
		var end time.Time
		if k.Expires != nil && *k.Expires != "" {
			if end, err = time.Parse(time.RFC3339, *k.Expires); err != nil {
				return nil, err
			}
		}
		out[k.KeyID] = root.NewExpiringKey(v, time.Time{}, end)
	}
	return out, nil
}
