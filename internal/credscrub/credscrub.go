package credscrub

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Mode selects how strict the ambiguous prefixless rules are.
type Mode uint8

const (
	// Strict applies every rule everywhere: the chat gate's refusal on rows
	// that never take an id of a key's shape.
	Strict Mode = iota
	// Trace skips the ambiguous prefixless rules (32-hex, 40-character AWS
	// secret) under an id-like field name, so a step trace keeps its trace and
	// span ids readable.
	Trace
)

// Redacted replaces a detected credential.
const Redacted = "[redacted]"

// maxDepth bounds the walk (nested maps, arrays and JSON-in-strings).
const maxDepth = 32

// credentialNames are argument and JSON field names whose value is a
// credential whatever it holds. Compared lower-cased with '-' as '_'.
var credentialNames = map[string]bool{
	"secret": true, "secret_ref": true, "api_key": true, "apikey": true, "x_api_key": true,
	"provider_key": true, "password": true, "passwd": true, "token": true, "access_token": true,
	"refresh_token": true, "id_token": true, "session_token": true, "client_secret": true,
	"private_key": true, "credential": true, "credentials": true, "plaintext": true,
	"authorization": true, "bearer": true, "access_key": true, "secret_key": true,
	"aws_secret_access_key": true, "x_goog_api_key": true,
}

// queryCredentialNames are URL query parameter names whose value is a
// credential (a query string's "key" is Google's API key parameter).
var queryCredentialNames = map[string]bool{"key": true, "sig": true, "signature": true, "auth": true}

// prefixRules are the provider key prefixes, longest first where one is a
// prefix of another. A token matches when it starts with the prefix and the
// rest is a key-like body (keyBody).
var prefixRules = []string{
	"sk-ant-", "sk-proj-", "sk-svcacct-", "sk-or-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "sk-",
	"AIza", "gsk_", "xai-", "pplx-", "r8_", "hf_", "fw_", "csk-", "nvapi-", "tgp_v1_",
	"ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
	"sbo-vk-", "sbo-at-", "sbo_", "sbgw_",
}

// Rule names (what Find reports alongside the path).
const (
	RuleName   = "credential name"
	RulePrefix = "provider key"
	RuleAWSID  = "AWS access key id"
	RuleJWT    = "JSON web token"
	RuleBearer = "bearer value"
	RuleHex32  = "32-hex key"
	RuleAWS40  = "AWS secret key"
	RuleURL    = "URL credential"
)

// Finding is where a credential was found and which rule matched. It never
// carries the value.
type Finding struct {
	Path string
	Rule string
}

// Find reports the first credential in v (a decoded JSON value: maps, slices,
// strings, numbers), walking map keys in sorted order.
func Find(v any, mode Mode) (Finding, bool) {
	var out Finding
	found := walkFind(v, "", "", mode, 0, &out)
	return out, found
}

func walkFind(v any, path, field string, mode Mode, depth int, out *Finding) bool {
	if depth > maxDepth {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if path != "" {
				p = path + "." + k
			}
			if isCredentialName(k) && !empty(x[k]) {
				*out = Finding{Path: p, Rule: RuleName}
				return true
			}
			if walkFind(x[k], p, k, mode, depth+1, out) {
				return true
			}
		}
	case []any:
		for i, el := range x {
			if walkFind(el, fmt.Sprintf("%s[%d]", path, i), field, mode, depth+1, out) {
				return true
			}
		}
	case string:
		if rule, ok := stringRule(x, field, mode, depth); ok {
			*out = Finding{Path: path, Rule: rule}
			return true
		}
	}
	return false
}

// HasCredential reports whether the string s holds a credential, as a value
// of a field named field.
func HasCredential(s, field string, mode Mode) bool {
	_, ok := stringRule(s, field, mode, 0)
	return ok
}

// Scrubbed returns a deep copy of v with every credential replaced by
// Redacted. v is never modified.
func Scrubbed(v any, mode Mode) any { return scrub(v, "", mode, 0, false) }

// RedactInPlace replaces every credential in m by Redacted, in place, so a
// recorder that serializes m afterwards holds none.
func RedactInPlace(m map[string]any, mode Mode) {
	if m != nil {
		scrub(m, "", mode, 0, true)
	}
}

func scrub(v any, field string, mode Mode, depth int, inPlace bool) any {
	if depth > maxDepth {
		return Redacted
	}
	switch x := v.(type) {
	case map[string]any:
		out := x
		if !inPlace {
			out = make(map[string]any, len(x))
		}
		for k, el := range x {
			if isCredentialName(k) && !empty(el) {
				out[k] = Redacted
				continue
			}
			out[k] = scrub(el, k, mode, depth+1, inPlace)
		}
		return out
	case []any:
		out := x
		if !inPlace {
			out = make([]any, len(x))
		}
		for i, el := range x {
			out[i] = scrub(el, field, mode, depth+1, inPlace)
		}
		return out
	case string:
		if _, ok := stringRule(x, field, mode, depth); ok {
			return Redacted
		}
		return x
	}
	return v
}

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	}
	return false
}

func normName(k string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "_")
}

func isCredentialName(k string) bool { return credentialNames[normName(k)] }

// isIDField is a field whose value is an identifier: the ambiguous prefixless
// rules skip it in Trace mode.
func isIDField(field string) bool {
	f := normName(field)
	if f == "id" || strings.HasSuffix(f, "_id") || strings.HasSuffix(f, "_ids") {
		return true
	}
	switch f {
	case "digest", "hash", "sha", "sha256", "etag", "fingerprint", "machine_fingerprint", "cursor", "view", "path":
		return true
	}
	return false
}

// stringRule is the string half of the table.
func stringRule(s, field string, mode Mode, depth int) (string, bool) {
	if depth > maxDepth {
		return "", false
	}
	t := strings.TrimSpace(s)
	if t == "" {
		return "", false
	}
	// A string that is itself a JSON document is decoded and walked.
	if (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
		var decoded any
		if json.Unmarshal([]byte(t), &decoded) == nil {
			var f Finding
			if walkFind(decoded, "", field, mode, depth+1, &f) {
				return f.Rule, true
			}
		}
	}
	ambiguous := mode == Strict || !isIDField(field)
	// URLs: userinfo and query values.
	for _, w := range strings.Fields(t) {
		if !strings.Contains(w, "://") {
			continue
		}
		if rule, ok := urlRule(w, mode, depth); ok {
			return rule, ok
		}
	}
	toks := tokens(t)
	for i, tok := range toks {
		if i > 0 && strings.EqualFold(toks[i-1], "bearer") && len(tok) >= 16 {
			return RuleBearer, true
		}
		if rule, ok := tokenRule(tok, ambiguous); ok {
			return rule, true
		}
	}
	return "", false
}

func urlRule(raw string, mode Mode, depth int) (string, bool) {
	u, err := url.Parse(strings.Trim(raw, `"'<>(),;`))
	if err != nil || u.Host == "" {
		return "", false
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			return RuleURL, true
		}
		if _, ok := tokenRule(u.User.Username(), true); ok {
			return RuleURL, true
		}
	}
	q, _ := url.ParseQuery(u.RawQuery)
	for k, vs := range q {
		for _, v := range vs {
			if strings.TrimSpace(v) == "" {
				continue
			}
			n := normName(k)
			if credentialNames[n] || queryCredentialNames[n] {
				return RuleURL, true
			}
			if _, ok := stringRule(v, k, mode, depth+1); ok {
				return RuleURL, true
			}
		}
	}
	return "", false
}

// tokens splits a string into candidate tokens: runs of the characters a key
// is written in.
func tokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return false
		case r == '_' || r == '-' || r == '.' || r == '/' || r == '+' || r == '~':
			return false
		}
		return true
	})
}

// tokenRule is the token half of the table, top-down.
func tokenRule(tok string, ambiguous bool) (string, bool) {
	if isJWT(tok) {
		return RuleJWT, true
	}
	if ambiguous && isAWSSecret(tok) {
		return RuleAWS40, true
	}
	for _, seg := range strings.Split(tok, "/") {
		if isAWSKeyID(seg) {
			return RuleAWSID, true
		}
		for _, pre := range prefixRules {
			if strings.HasPrefix(seg, pre) && keyBody(seg[len(pre):]) {
				return RulePrefix, true
			}
		}
		if ambiguous && isHex32(seg) {
			return RuleHex32, true
		}
	}
	return "", false
}

// keyBody reports a key-like body: at least 20 characters of [A-Za-z0-9_-],
// one unbroken alphanumeric run of at least 12, and either a digit and a
// letter or a run of at least 24. Ordinary names ("reporting_bot",
// "inference_production_2026") fail it.
func keyBody(b string) bool {
	if len(b) < 20 {
		return false
	}
	run, longest := 0, 0
	digit, letter := false, false
	for _, r := range b {
		switch {
		case r >= '0' && r <= '9':
			digit = true
			run++
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			letter = true
			run++
		case r == '_' || r == '-':
			run = 0
		default:
			return false
		}
		if run > longest {
			longest = run
		}
	}
	return longest >= 12 && ((digit && letter) || longest >= 24)
}

func isAWSKeyID(s string) bool {
	if len(s) != 20 || !(strings.HasPrefix(s, "AKIA") || strings.HasPrefix(s, "ASIA")) {
		return false
	}
	for _, r := range s[4:] {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func isHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	digit, alpha := false, false
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			alpha = true
		default:
			return false
		}
	}
	return digit && alpha
}

// isAWSSecret is the 40-character AWS secret access key shape: base64
// characters with a lower-case letter, an upper-case letter and a digit, and
// no path shape (no leading or doubled slash).
func isAWSSecret(s string) bool {
	if len(s) != 40 || strings.HasPrefix(s, "/") || strings.Contains(s, "//") || strings.Contains(s, ".") {
		return false
	}
	lower, upper, digit := false, false, false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case r == '/' || r == '+':
		default:
			return false
		}
	}
	return lower && upper && digit
}

func isJWT(s string) bool {
	if !strings.HasPrefix(s, "eyJ") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) < 10 {
			return false
		}
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
				return false
			}
		}
	}
	return true
}
