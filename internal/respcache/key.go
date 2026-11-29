package respcache

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// keyVersion domain-separates the key material; a change to the key's
// definition changes it, so old entries simply miss. v2 added the forwarded
// answer-changing request headers (Request.Headers, W2M-61 SQ-3).
const keyVersion = "sbo-respcache-key-v2"

// MaxNormalizedBytes bounds the canonical request a key is derived from. A
// larger body is not cached (its normalization would cost more than the
// lookup saves, and a cached answer to it would be a large sealed row).
const MaxNormalizedBytes = 1 << 20

// Request is what a lookup or a store keys on: the ids of review F-15's key
// and the request body as it will be forwarded.
type Request struct {
	Org, KeyID, Service string
	// EndUserHash is the per-org keyed HMAC of the end user (seam S-11);
	// "" when there is none.
	EndUserHash string
	// EndUserVerified is true only when the end user was verified (lane
	// W2-IDENT's hook H-1). An unverified end user never enters a shared
	// key.
	EndUserVerified bool
	// Model is the plan's first attempt's model.
	Model, PolicyHash, Endpoint, Kind string
	Streaming                         bool
	Body                              []byte
	// Headers are the client request headers the gateway forwards to the
	// upstream (anthropic-beta, anthropic-version and the like), which can
	// change the answer as much as the body can. They enter the key and the
	// semantic partition, so two requests that differ only in such a header
	// never share an answer. Names compare case-insensitively; values are
	// compared verbatim and in order. nil and empty are the same: none.
	Headers map[string][]string
}

// Uncacheable reasons (Derived.Reason). Closed vocabulary.
const (
	ReasonNoKey        = "no_app_key"
	ReasonNoModel      = "no_model"
	ReasonBodyNotJSON  = "body_not_json"
	ReasonBodyTooLarge = "body_too_large"
	ReasonSampling     = "sampling"
)

// Derived is a request's cache identity: whether it may be cached and, if
// so, the key material (to be HMACed under the policy's salt), the semantic
// partition material and the text the semantic tier embeds.
type Derived struct {
	Cacheable bool
	// Reason says why a request is not cacheable.
	Reason string
	// Scope is the namespace scope the key is in: "key:<id>" or
	// "svc:<service>".
	Scope string
	// Shared is true when Scope is a service's shared namespace.
	Shared bool
	// Material is the exact key's material.
	Material []byte
	// Partition is everything in Material except the message text: the
	// semantic tier matches only inside one partition, so it never serves
	// across orgs, scopes, end users, models, policies, endpoints, stream
	// shapes or request parameters.
	Partition []byte
	// SemanticText is the request's message text, role-tagged, for the
	// embeddings call.
	SemanticText string
}

// scopeRule is one row of the namespace table: when it applies, the scope
// and whether the end user enters the key.
type scopeRule struct {
	name    string
	applies func(Policy, Request) bool
	scope   func(Request) (scope string, shared bool)
}

// scopeRules is the ordered namespace table (review F-15). The first row
// that applies wins.
var scopeRules = []scopeRule{
	// A shared namespace is used only for a verified end user on a service.
	{"service_verified_end_user", func(p Policy, r Request) bool {
		return p.Namespace == NamespaceService && r.Service != "" && r.EndUserVerified && r.EndUserHash != ""
	}, func(r Request) (string, bool) { return "svc:" + r.Service, true }},
	// Everything else is per app key: no verified end user, no service, or
	// the key namespace.
	{
		"per_key", func(Policy, Request) bool { return true },
		func(r Request) (string, bool) { return "key:" + r.KeyID, false },
	},
}

// droppedFields are the top-level request fields that do not change the
// answer and are removed before the key is derived. The stream flag is
// removed here and folded back in as its own key part (a streamed answer is
// stored as its event stream, so it is never served to a non-streamed
// request, nor the reverse).
var droppedFields = []string{"stream", "stream_options", "user", "metadata"}

// temperaturePaths are the places a request carries its sampling
// temperature, per wire shape: top level (OpenAI, Anthropic) and Gemini's
// generationConfig.
var temperaturePaths = [][]string{{"temperature"}, {"generationConfig", "temperature"}}

// textFields are the top-level fields that carry message text, per wire
// shape: messages (OpenAI chat, Anthropic), system (Anthropic), input
// (OpenAI Responses), prompt (completions), contents and
// systemInstruction (Gemini).
var textFields = []string{"messages", "system", "input", "prompt", "contents", "systemInstruction", "instructions"}

// Derive computes the request's cache identity under p. A request that may
// not be cached says why; nothing about it is a refusal of the request.
func Derive(p Policy, r Request) Derived {
	p = p.Normalize()
	switch {
	case r.KeyID == "":
		return Derived{Reason: ReasonNoKey}
	case strings.TrimSpace(r.Model) == "":
		return Derived{Reason: ReasonNoModel}
	}
	canon, text, reason := normalize(p, r.Body)
	if reason != "" {
		return Derived{Reason: reason}
	}
	d := Derived{Cacheable: true, SemanticText: text}
	for _, row := range scopeRules {
		if row.applies(p, r) {
			d.Scope, d.Shared = row.scope(r)
			break
		}
	}
	stream := "0"
	if r.Streaming {
		stream = "1"
	}
	head := lp(nil, keyVersion, r.Org, d.Scope, r.EndUserHash, r.Model, r.PolicyHash, r.Endpoint, r.Kind, stream, headerPart(r.Headers))
	bodySum := sha256.Sum256(canon)
	d.Material = lp(append([]byte(nil), head...), "body", hex.EncodeToString(bodySum[:]))
	shapeSum := sha256.Sum256(shapeOf(canon))
	d.Partition = lp(append([]byte(nil), head...), "shape", hex.EncodeToString(shapeSum[:]))
	return d
}

// lp appends each part length-prefixed (8-byte big-endian length), so no two
// part lists share an encoding.
func lp(dst []byte, parts ...string) []byte {
	var n [8]byte
	for _, s := range parts {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		dst = append(dst, n[:]...)
		dst = append(dst, s...)
	}
	return dst
}

// headerPart is the forwarded headers' key part: each lower-cased name with
// its values, length-prefixed, names sorted. Two spellings of one name are
// merged, in the sorted order of the spellings, so the part does not depend
// on map order.
func headerPart(h map[string][]string) string {
	if len(h) == 0 {
		return ""
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	merged := map[string][]string{}
	var lower []string
	for _, k := range names {
		l := strings.ToLower(k)
		if _, seen := merged[l]; !seen {
			lower = append(lower, l)
		}
		merged[l] = append(merged[l], h[k]...)
	}
	sort.Strings(lower)
	var out []byte
	for _, l := range lower {
		out = lp(out, string(lp(nil, append([]string{l}, merged[l]...)...)))
	}
	return string(out)
}

// KeyHash is the stored key: the HMAC-SHA-256 of material under salt, hex.
// The salt is the policy's own, sealed at rest; without it a key hash does
// not confirm a guessed request.
func KeyHash(salt, material []byte) string {
	m := hmac.New(sha256.New, salt)
	m.Write(material)
	return hex.EncodeToString(m.Sum(nil))
}

// normalize returns the canonical JSON of the fields that change the answer
// and the request's message text, or a reason it may not be cached.
func normalize(p Policy, body []byte) (canon []byte, text, reason string) {
	if len(body) > MaxNormalizedBytes {
		return nil, "", ReasonBodyTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil || dec.More() {
		return nil, "", ReasonBodyNotJSON
	}
	for _, f := range droppedFields {
		delete(obj, f)
	}
	if sampled(obj) && !p.AllowSampling {
		return nil, "", ReasonSampling
	}
	canon, err := canonical(obj)
	if err != nil {
		return nil, "", ReasonBodyNotJSON
	}
	return canon, semanticText(obj), ""
}

// sampled reports whether the request samples: a temperature that is absent
// (the provider's default is non-zero) or not zero.
func sampled(obj map[string]any) bool {
	for _, path := range temperaturePaths {
		v, ok := lookupPath(obj, path)
		if !ok {
			continue
		}
		n, isNum := v.(json.Number)
		if !isNum {
			return true
		}
		f, err := n.Float64()
		return err != nil || f != 0
	}
	return true
}

func lookupPath(obj map[string]any, path []string) (any, bool) {
	var cur any = obj
	for _, k := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// canonical marshals v with sorted object keys (encoding/json sorts map
// keys), numbers as written and no HTML escaping.
func canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("respcache: canonical: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// shapeOf is the canonical request with its message text removed, plus the
// message roles in order: the semantic tier's partition, so two requests
// that differ in anything but their text never match.
func shapeOf(canon []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return canon
	}
	roles := []string{}
	for _, f := range textFields {
		if v, ok := obj[f]; ok {
			collectRoles(v, &roles)
			delete(obj, f)
		}
	}
	obj["\x00roles"] = roles
	out, err := canonical(obj)
	if err != nil {
		return canon
	}
	return out
}

func collectRoles(v any, roles *[]string) {
	list, ok := v.([]any)
	if !ok {
		return
	}
	for _, it := range list {
		if m, ok := it.(map[string]any); ok {
			if r, ok := m["role"].(string); ok {
				*roles = append(*roles, r)
				continue
			}
		}
		*roles = append(*roles, "")
	}
}

// semanticText is the request's message text, one role-tagged line per
// text part, in field order then message order.
func semanticText(obj map[string]any) string {
	var b strings.Builder
	fields := append([]string(nil), textFields...)
	sort.Strings(fields)
	for _, f := range fields {
		v, ok := obj[f]
		if !ok {
			continue
		}
		collectText(&b, f, v, 0)
	}
	return b.String()
}

// collectText walks v depth-first and writes every string under a "text" or
// "content" key (or a bare string) with its nearest role.
func collectText(b *strings.Builder, role string, v any, depth int) {
	if depth > 12 {
		return
	}
	switch t := v.(type) {
	case string:
		if t != "" {
			b.WriteString(role)
			b.WriteString(": ")
			b.WriteString(t)
			b.WriteByte('\n')
		}
	case []any:
		for _, it := range t {
			collectText(b, role, it, depth+1)
		}
	case map[string]any:
		if r, ok := t["role"].(string); ok {
			role = r
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch k {
			case "text", "content", "parts":
				collectText(b, role, t[k], depth+1)
			}
		}
	}
}
