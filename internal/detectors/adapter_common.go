package detectors

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// adapter_common.go holds what the adapter rows share: the request and
// response helpers and the conventions every row follows.
//
// Conventions of every row (adapter_*.go):
//
//   - Build skips an empty segment (it has nothing to examine) and refuses an
//     input CheckInput refuses. A Build that returns no request (every
//     segment empty) is a call with nothing to send; detectorsnet reads it as
//     an empty verdict.
//   - Parse returns findings and replacements keyed by Input.Segments
//     indexes: it maps a request-local position back through
//     Request.Segments itself, so a merged verdict needs no further mapping.
//   - Parse refuses a non-2xx status, a body over MaxResponseBytes and a
//     shape it cannot read, and never keeps a vendor's matched text, its
//     redacted text or its output text: only category, score and offsets.
//   - Fields lists the row-specific Config fields (plus threshold,
//     categories, hook_mode and auth_mode where they apply). The shared
//     fields every detector has (name, enabled, timeout_ms, fail_mode) are
//     not repeated.

// Row-wide bounds.
const (
	// maxFindingsPerResponse bounds the findings one response may carry; a
	// response with more is refused (a detector that names thousands of
	// findings for one call is broken or hostile).
	maxFindingsPerResponse = 4096
	// defaultVendorTimeout is the default deadline of a vendor or webhook
	// call on the request path.
	defaultVendorTimeout = 2 * time.Second
	// defaultUpstreamTimeout is the default deadline of a guard-model call
	// through an org upstream (a generation, not a classification).
	defaultUpstreamTimeout = 3 * time.Second
)

// errResponse wraps every Parse refusal. Its messages never carry response
// text: only shapes, positions and counts.
var errResponse = errors.New("detectors: unreadable detector response")

// responseError is a Parse refusal.
func responseError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errResponse, fmt.Sprintf(format, args...))
}

// optionalCredential lists, per row, the Credential fields the row uses when
// present but does not require. It is the rows' own data (a table keyed by
// row), read through CredentialRequired.
var optionalCredential = map[Kind]map[string]bool{
	KindBedrockGuardrail: {"session_token": true},
	KindWebhook:          {"api_key": true},
	KindCustomHook:       {"api_key": true},
}

// CredentialRequired returns the Credential fields a's row cannot be called
// without, in the row's order: Adapter.Credential minus the fields the row
// uses only when present (an AWS session token, a webhook's bearer key).
// An Azure row in managed-identity mode needs none of them; the caller
// decides that from the request's SignKind, not from this list.
func CredentialRequired(a Adapter) []string {
	var out []string
	for _, f := range a.Credential {
		if !optionalCredential[a.Kind][f] {
			out = append(out, f)
		}
	}
	return out
}

// jsonRequest builds a POST request with a JSON body.
func jsonRequest(rawURL string, sign SignKind, segs []int, body any) (Request, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return Request{}, fmt.Errorf("detectors.jsonRequest: %w", err)
	}
	return Request{
		Method:   "POST",
		URL:      rawURL,
		Header:   map[string]string{"Content-Type": "application/json"},
		Body:     b,
		Sign:     sign,
		Segments: segs,
	}, nil
}

// nonEmptySegments returns the indexes of the segments that carry text.
func nonEmptySegments(in Input) []int {
	var out []int
	for i, s := range in.Segments {
		if strings.TrimSpace(s) != "" {
			out = append(out, i)
		}
	}
	return out
}

// checkBuild is the shared Build preamble: the input must pass CheckInput
// for a row of kind k and segment limit maxSegment. (A row's Build takes its
// limits as values, not its row var, which would be an initialization
// cycle.)
func checkBuild(k Kind, maxSegment int, in Input) error {
	if err := CheckInput(Adapter{Kind: k, MaxSegmentBytes: maxSegment}, in); err != nil {
		return fmt.Errorf("detectors: %s cannot take this input: %w", k, err)
	}
	return nil
}

// decodeResponse refuses a non-2xx status or an oversize body, then decodes
// body into v. encoding/json bounds nesting depth, so hostile JSON is an
// error, never a panic.
func decodeResponse(status int, body []byte, v any) error {
	if status < 200 || status > 299 {
		return responseError("status %d", status)
	}
	if len(body) > MaxResponseBytes {
		return responseError("body is over %d bytes", MaxResponseBytes)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return responseError("not the expected JSON shape")
	}
	return nil
}

// normCategory renders a vendor name as a finding category: prefix plus the
// name lowercased, every character outside [a-z0-9_.:/-] replaced with '_',
// bounded at MaxCategoryLen bytes, so a Config.Categories entry can name it.
func normCategory(prefix, name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	b.WriteString(prefix)
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '.', r == ':', r == '/', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == prefix {
		out += "unknown"
	}
	if len(out) > MaxCategoryLen {
		out = out[:MaxCategoryLen]
	}
	return out
}

// segmentAt maps a request-local position to its Input.Segments index.
func segmentAt(req Request, pos int) (int, bool) {
	if pos < 0 || pos >= len(req.Segments) {
		return 0, false
	}
	return req.Segments[pos], true
}

// scoreOK reports whether s is a usable score.
func scoreOK(s float64) bool { return s >= 0 && s <= 1 }

// byteSpan checks a byte span [start, end) against a segment of n bytes.
func byteSpan(start, end, n int) (*Span, bool) {
	if start < 0 || end <= start || end > n {
		return nil, false
	}
	return &Span{Start: start, End: end}, true
}

// codePointSpan converts a span given in Unicode code points (offset,
// length) into a byte span of text. ok is false when it falls outside the
// text or is empty.
func codePointSpan(text string, offset, length int) (*Span, bool) {
	if offset < 0 || length <= 0 {
		return nil, false
	}
	start, end, cp := -1, -1, 0
	for i := range text {
		if cp == offset {
			start = i
		}
		if cp == offset+length {
			end = i
			break
		}
		cp++
	}
	if start < 0 {
		return nil, false
	}
	if end < 0 {
		if cp != offset+length {
			return nil, false
		}
		end = len(text)
	}
	return &Span{Start: start, End: end}, true
}

// textRecords counts Azure text records: one per started 1,000 characters
// (Unicode code points), at least one per document.
func textRecords(text string) int64 {
	n := utf8.RuneCountInString(text)
	if n == 0 {
		return 1
	}
	return int64((n + 999) / 1000)
}

// azureEndpoint checks an Azure resource endpoint (https://<resource>.<zone>)
// carries no path beyond "/" and no query: the row appends the operation path
// and api-version itself.
func azureEndpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", configError("endpoint is not a URL")
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return "", configError("endpoint must be the Azure resource endpoint only (https://<resource>.cognitiveservices.azure.com), with no path or query")
	}
	return "https://" + u.Host, nil
}

// managedIdentityHostSuffixes are the host suffixes this server's own Azure
// managed-identity token may be sent to (review W2-EXTDET D1, lead ruling
// L-226): Azure AI services custom-subdomain endpoints in the public cloud,
// the only hosts the token's resource (azureCognitiveResource) is valid for.
// Both Azure rows (Content Safety, Language) reach such an endpoint; neither
// targets Azure OpenAI, so ".openai.azure.com" is deliberately absent, and
// the sovereign clouds (their own token resources) are not offered.
var managedIdentityHostSuffixes = []string{".cognitiveservices.azure.com"}

// azureResourceLabelRE is one Azure custom-subdomain label: the resource name
// in front of a managedIdentityHostSuffixes entry.
var azureResourceLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ManagedIdentityHostAllowed reports whether host (a URL's hostname) may
// receive this server's managed-identity token: exactly one resource label
// followed by a managedIdentityHostSuffixes entry, compared lowercase. Any
// other host, public or not, is refused, so an admin cannot point a
// managed-identity detector at a host of their own and collect the server's
// token (review W2-EXTDET D1).
func ManagedIdentityHostAllowed(host string) bool {
	host = strings.ToLower(host)
	for _, suffix := range managedIdentityHostSuffixes {
		label, ok := strings.CutSuffix(host, suffix)
		if ok && azureResourceLabelRE.MatchString(label) {
			return true
		}
	}
	return false
}

// ManagedIdentityHostSuffixes returns the host suffixes ManagedIdentityHostAllowed
// accepts, for an admin-facing refusal or form hint.
func ManagedIdentityHostSuffixes() []string {
	return append([]string(nil), managedIdentityHostSuffixes...)
}

// azureTarget is the shared part of the Azure rows' Validate and Build: the
// resource endpoint's base URL and the sign kind of c.AuthMode. In
// managed-identity mode the endpoint's host must pass
// ManagedIdentityHostAllowed, so the server's token never leaves for a host
// outside Azure AI services.
func azureTarget(c Config) (string, SignKind, error) {
	sign, err := azureAuthSign(c.AuthMode)
	if err != nil {
		return "", SignNone, err
	}
	base, err := azureEndpoint(c.Endpoint)
	if err != nil {
		return "", SignNone, err
	}
	if sign == SignAzureToken {
		u, err := url.Parse(base)
		if err != nil || !ManagedIdentityHostAllowed(u.Hostname()) {
			return "", SignNone, configError("auth_mode managed_identity sends this server's Azure token, so the endpoint must be an Azure AI services resource endpoint (https://<resource>%s); use auth_mode key for any other endpoint", strings.Join(managedIdentityHostSuffixes, " or https://<resource>"))
		}
	}
	return base, sign, nil
}

// azureAuthSign returns the sign kind for a Config.AuthMode of an Azure row.
func azureAuthSign(mode string) (SignKind, error) {
	switch mode {
	case "", AuthModeKey:
		return SignAzureKey, nil
	case AuthModeManagedIdentity:
		return SignAzureToken, nil
	}
	return SignNone, configError("auth_mode %q must be key or managed_identity", mode)
}

// validateAzure is the shared Validate of the Azure rows (azureTarget).
func validateAzure(c Config) error {
	_, _, err := azureTarget(c)
	return err
}
