package cloudsession

import (
	"encoding/json"
	"strings"
)

// claim.go: where a cloud-session flush finds the account email its session
// claims (contract A2 of lane CCP-INT). The org server files a session a
// cloud capture token landed under the member whose email it claims
// (internal/shiptoken ResolveClaim), so the flush sends it in the
// X-SBO-Claimed-Email header. It is a claim, never a credential: anything in
// the VM can set it.

// ClaimSource is an agent row's claim column: an environment variable the
// vendor sets to the signed-in account's email, then a JSON file under $HOME
// holding the cached login, read at JSONPath. Empty fields are skipped.
type ClaimSource struct {
	Env      string
	HomeFile string
	JSONPath []string
}

// Claim sources a flush reports (the result's claim_source field).
const (
	ClaimFromEnv  = "env"
	ClaimFromFile = "home_file"
	ClaimFromNone = "none"
)

// ClaimEmail resolves the claimed email: the row's variable when set and
// non-empty, else the string at JSONPath in the row's home file (readHome is
// given the path relative to $HOME and returns its bytes). It returns the
// trimmed value and where it came from; the shape is checked by the
// deliverer (shiptoken.NormalizeClaim).
func ClaimEmail(c ClaimSource, env LookupEnv, readHome func(rel string) ([]byte, error)) (email, source string) {
	if c.Env != "" && env != nil {
		if v, ok := env(c.Env); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), ClaimFromEnv
		}
	}
	if c.HomeFile == "" || len(c.JSONPath) == 0 || readHome == nil {
		return "", ClaimFromNone
	}
	b, err := readHome(c.HomeFile)
	if err != nil {
		return "", ClaimFromNone
	}
	var cur any
	if json.Unmarshal(b, &cur) != nil {
		return "", ClaimFromNone
	}
	for _, k := range c.JSONPath {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", ClaimFromNone
		}
		cur = m[k]
	}
	if v, ok := cur.(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), ClaimFromFile
	}
	return "", ClaimFromNone
}
