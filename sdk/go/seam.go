package superbased

// seam.go is the AI Apps governance seam on the SDK side (contract
// docs/plans/ai-apps-seam-build-contract-2026-12-02.md sections 2.2, 2.3, 2.5
// and 2.7): the admission_route setting, verification of a signed policy pull
// (pinned key, ETag), the deterministic v1 subset evaluated in-process, the
// capability tokens that refuse a body this SDK cannot run, and the
// token-cap lease client. Python, TypeScript and Java hold the same rules;
// all four are tested against sdk/contract/verdict-cases.json,
// admission-route-cases.json and policy-verify-cases.json.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// Admission routes and their sources (orgcontract sdkapp.go).
const (
	RouteInSDK = "in-sdk"
	RouteOrg   = "org"
	RouteEdge  = "edge"
	RouteBoth  = "both"
	RouteNone  = "none"

	RouteSourceArgument = "argument"
	RouteSourceEnv      = "env"
	RouteSourceSDKFile  = "sdk_file"
	RouteSourceLegacy   = "legacy_destination"
	RouteSourceDefault  = "default"

	envAdmissionRoute = "SUPERBASED_ADMISSION_ROUTE"
	envPolicyKeyPin   = "SUPERBASED_POLICY_KEY_PIN"
	envOrgID          = "SUPERBASED_ORG_ID"
	// envBoundService and envBoundEnvironmentID name the app an SDK key given
	// by argument or environment is bound to (the SDK-held file's service and
	// environment_id lines otherwise).
	envBoundService       = "SUPERBASED_BOUND_SERVICE"
	envBoundEnvironmentID = "SUPERBASED_BOUND_ENVIRONMENT_ID"

	docsRoute  = "https://superbased.app/docs/sdk#admission-route"
	docsPolicy = "https://superbased.app/docs/sdk#in-sdk-policy"

	keyAdmissionRoute         = "sbo.admission.route"
	keyAdmissionRouteSource   = "sbo.admission.route_source"
	keyAdmissionPolicyVersion = "sbo.admission.policy_version"

	// DegradedRouteNotConfigured: no admission route is set, so no check
	// was made and nothing was called.
	DegradedRouteNotConfigured = "route_not_configured"
	routeNoneReason            = "admission is not configured: run superbased-sdk setup or set SUPERBASED_ADMISSION_ROUTE"
	routeOrgMissing            = "admission goes to the organization, but the gateway address or SDK key is missing: run superbased-sdk setup, or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY"

	noPinWarning = "superbased: in-SDK checks need the organization's key: run superbased-sdk setup again"
	// noOrgIDWarning (P3, operator 2026-12-02): a credential file with a pin
	// and no org_id (an older file) never pulls a policy unbound; D8: why,
	// the command, the link.
	noOrgIDWarning = "superbased: in-SDK checks need the organization id, and this SDK credential file has none (it predates in-SDK policy); requests are checked by the organization instead. Re-run setup: superbased-sdk setup; see " + docsPolicy
	// noServiceWarning (finding L1a): the signed policy is checked against the
	// app the key is bound to, so with none known the pull is refused, never
	// verified against the server's unsigned answer alone; D8 copy.
	noServiceWarning  = "superbased: in-SDK checks need the app this SDK key is bound to, and none is known (the SDK credential file predates key binding, and SUPERBASED_BOUND_SERVICE is not set); requests are checked by the organization instead. Re-run setup: superbased-sdk setup; see " + docsPolicy
	keyChangedWarning = "superbased: the organization's signing key changed: re-run superbased-sdk setup to trust the new key"

	leaseExpiredReason = "the app's token budget could not be confirmed with the organization (lease expired)"
	capExhaustedReason = "the app's token budget is used up for this period; raise the cap on the organization's Limits page or wait for the next window"
)

var admissionRoutes = []string{RouteInSDK, RouteOrg, RouteEdge, RouteBoth}

var legacyRoutes = map[string]struct {
	route   string
	sources []string
}{
	DestinationOnline: {RouteOrg, []string{"argument", "env", "sdk_file", "inferred"}},
	DestinationLocal:  {RouteEdge, []string{"argument", "env", "sdk_file"}},
	DestinationBoth:   {RouteBoth, []string{"argument", "env", "sdk_file"}},
}

// ResolveAdmissionRoute walks the contract 2.7 table: the argument, then
// SUPERBASED_ADMISSION_ROUTE, then the SDK-held file's admission_route line;
// unset, the legacy destination mapping; else none. An invalid value is an
// error (init fails, no fallback).
func ResolveAdmissionRoute(argument, envValue, sdkFileValue, destination, destinationSource string) (string, string, error) {
	for _, c := range []struct{ raw, src, where string }{
		{argument, RouteSourceArgument, "Options.AdmissionRoute"},
		{envValue, RouteSourceEnv, envAdmissionRoute},
		{sdkFileValue, RouteSourceSDKFile, "the SDK-held file's admission_route= line"},
	} {
		v := strings.ToLower(strings.TrimSpace(c.raw))
		if v == "" {
			continue
		}
		for _, r := range admissionRoutes {
			if v == r {
				return v, c.src, nil
			}
		}
		return "", "", fmt.Errorf("%s is %q, which is not an admission route: set it to one of %s (run superbased-sdk setup to write it for you); see %s",
			c.where, c.raw, strings.Join(admissionRoutes, ", "), docsRoute)
	}
	if l, ok := legacyRoutes[strings.ToLower(strings.TrimSpace(destination))]; ok {
		for _, s := range l.sources {
			if s == destinationSource {
				return l.route, RouteSourceLegacy, nil
			}
		}
	}
	return RouteNone, RouteSourceDefault, nil
}

// AnnounceLine is the init log line (contract 2.7, exact text).
func AnnounceLine(route, source string, policyVersion int64) string {
	l := "superbased: admission route " + route + " (" + source + ")"
	if policyVersion > 0 {
		l += " - policy v" + strconv.FormatInt(policyVersion, 10)
	}
	return l
}

// StaleLine warns that the organization published a newer policy.
func StaleLine(applied, published int64) string {
	return fmt.Sprintf("superbased: admission policy v%d applied, the organization published v%d", applied, published)
}

// --- Go-compatible text helpers -------------------------------------------------

func utf8Len(s string) int { return len(s) }

// --- strict decode and capability tokens (2.5) -------------------------------------

// seamBody is the admission.input body subset an SDK reads; decodeSeamBody
// rejects any key outside BodyV1 (reject code unknown_field).
type seamBody struct {
	Mode                   string          `json:"mode"`
	Strict                 bool            `json:"strict,omitempty"`
	Scope                  string          `json:"scope,omitempty"`
	SecretRemoteJudge      string          `json:"secret_remote_judge,omitempty"`
	JudgeChunkBytes        int             `json:"judge_chunk_bytes,omitempty"`
	JudgeChunkOverlapBytes int             `json:"judge_chunk_overlap_bytes,omitempty"`
	Prefilter              seamPrefilter   `json:"prefilter,omitempty"`
	Criteria               []seamCriterion `json:"criteria,omitempty"`
	Normalize              bool            `json:"normalize,omitempty"`
	ScanToolResults        bool            `json:"scan_tool_results,omitempty"`
	AppliesTo              *seamSelector   `json:"applies_to,omitempty"`
	Heuristics             string          `json:"heuristics,omitempty"`
	Order                  []string        `json:"order,omitempty"`
	Chain                  bool            `json:"chain,omitempty"`
	Allow                  *seamAllow      `json:"allow,omitempty"`
	Rate                   *seamRate       `json:"rate,omitempty"`
}

type seamPrefilter struct {
	Allow           []string `json:"allow,omitempty"`
	Deny            []string `json:"deny,omitempty"`
	MaxMessageBytes int      `json:"max_message_bytes,omitempty"`
}

type seamCriterion struct {
	ID            string   `json:"id"`
	Type          string   `json:"type"`
	Name          string   `json:"name,omitempty"`
	Definition    string   `json:"definition,omitempty"`
	Topics        []string `json:"topics,omitempty"`
	Decision      string   `json:"decision"`
	Severity      string   `json:"severity,omitempty"`
	FailMode      string   `json:"fail_mode,omitempty"`
	TimeoutMillis int      `json:"timeout_ms,omitempty"`
	Categories    []string `json:"categories,omitempty"`
	Action        string   `json:"action,omitempty"`
}

type seamSelector struct {
	Services []string `json:"services,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	Models   []string `json:"models,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

type seamAllow struct {
	Models    []string `json:"models,omitempty"`
	Providers []string `json:"providers,omitempty"`
}

type seamRate struct {
	PerInstance *struct {
		Requests      int `json:"requests"`
		WindowSeconds int `json:"window_seconds"`
	} `json:"per_instance,omitempty"`
}

func decodeSeamBody(raw []byte) (*seamBody, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b seamBody
	if err := dec.Decode(&b); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing bytes after the policy body")
	}
	return &b, nil
}

// SDK capability tokens (admission-sdk-capabilities.json).
const (
	capV1            = "sdk.admission.v1"
	capAllowlistRate = "admission.allowlist_rate"
	capJudge         = "judge"
	capUnknown       = "sdk.admission.unknown"
)

// AdvertisedCapabilities is what this SDK runs in-process.
var AdvertisedCapabilities = []string{capAllowlistRate, capV1}

var knownCriterionTypes = map[string]bool{"custom": true, "denied_topics": true, "external": true, "jailbreak": true, "pii": true, "secrets": true, "valid_use_case": true}

// capRow is one declarative row of admission-sdk-capabilities.json.
type capRow struct {
	token, when string
	args        []string
}

var capRows = []capRow{
	{capV1, "always", nil},
	{capAllowlistRate, "field_set", []string{"allow", "rate"}},
	{capJudge, "criterion_type", []string{"valid_use_case", "custom"}},
	{capJudge, "secret_remote_judge_on", nil},
	{capJudge, "criterion_field_set", []string{"fail_mode", "timeout_ms"}},
	{"sdk.admission.denied_topics", "criterion_type", []string{"denied_topics"}},
	{"sdk.admission.jailbreak", "criterion_type", []string{"jailbreak"}},
	{"sdk.admission.jailbreak", "field_set", []string{"heuristics"}},
	{"sdk.admission.pii", "criterion_type", []string{"pii"}},
	{"sdk.admission.secrets", "criterion_type", []string{"secrets"}},
	{capUnknown, "detector_fields_on_other_type", nil},
	{"sdk.admission.external", "criterion_type", []string{"external"}},
	{"sdk.admission.prefilter_regex", "prefilter_field_set", []string{"allow", "deny"}},
	{"sdk.admission.normalize", "field_set", []string{"normalize"}},
	{"sdk.admission.tool_results", "field_set", []string{"scan_tool_results"}},
	{"sdk.admission.order", "field_set", []string{"order", "chain"}},
	{capUnknown, "criterion_type_unknown", nil},
}

func (b *seamBody) fieldSet(k string) bool {
	switch k {
	case "allow":
		return b.Allow != nil
	case "rate":
		return b.Rate != nil
	case "heuristics":
		return b.Heuristics != ""
	case "normalize":
		return b.Normalize
	case "scan_tool_results":
		return b.ScanToolResults
	case "order":
		return len(b.Order) > 0
	case "chain":
		return b.Chain
	}
	return false
}

func (c seamCriterion) fieldSet(k string) bool {
	switch k {
	case "fail_mode":
		return c.FailMode != ""
	case "timeout_ms":
		return c.TimeoutMillis != 0
	}
	return false
}

// requiredCaps returns the SDK tokens b needs, sorted.
func (b *seamBody) requiredCaps() []string {
	seen := map[string]bool{}
	for _, r := range capRows {
		hit := false
		switch r.when {
		case "always":
			hit = true
		case "field_set":
			for _, k := range r.args {
				hit = hit || b.fieldSet(k)
			}
		case "secret_remote_judge_on":
			s := strings.ToLower(strings.TrimSpace(b.SecretRemoteJudge))
			hit = s != "" && s != "allow"
		case "prefilter_field_set":
			hit = len(b.Prefilter.Allow) > 0 || len(b.Prefilter.Deny) > 0
		case "criterion_type":
			for _, c := range b.Criteria {
				for _, t := range r.args {
					hit = hit || strings.TrimSpace(c.Type) == t
				}
			}
		case "criterion_field_set":
			for _, c := range b.Criteria {
				for _, k := range r.args {
					hit = hit || c.fieldSet(k)
				}
			}
		case "criterion_type_unknown":
			for _, c := range b.Criteria {
				hit = hit || !knownCriterionTypes[strings.TrimSpace(c.Type)]
			}
		case "detector_fields_on_other_type":
			for _, c := range b.Criteria {
				t := strings.TrimSpace(c.Type)
				hit = hit || (t != "pii" && t != "secrets" && (len(c.Categories) > 0 || c.Action != ""))
			}
		}
		if hit {
			seen[r.token] = true
		}
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// policyPlan is what this SDK does with a body.
type policyPlan struct {
	Outcome    string // local | route_to_org | refuse_policy
	RejectCode string
	Missing    []string
	Body       *seamBody
}

func planFor(raw []byte, advertised []string) policyPlan {
	b, err := decodeSeamBody(raw)
	if err != nil {
		return policyPlan{Outcome: "refuse_policy", RejectCode: "unknown_field", Missing: []string{}}
	}
	adv := map[string]bool{capJudge: true}
	for _, a := range advertised {
		adv[a] = true
	}
	req := b.requiredCaps()
	missing := []string{}
	judged := false
	for _, t := range req {
		judged = judged || t == capJudge
		if !adv[t] {
			missing = append(missing, t)
		}
	}
	if len(missing) > 0 {
		code := "capability_mismatch"
		for _, m := range missing {
			if m == capUnknown {
				code = "unknown_field"
			}
		}
		return policyPlan{Outcome: "refuse_policy", RejectCode: code, Missing: missing, Body: b}
	}
	if judged {
		return policyPlan{Outcome: "route_to_org", Missing: missing, Body: b}
	}
	return policyPlan{Outcome: "local", Missing: missing, Body: b}
}

func refusalMessage(code string, missing []string) string {
	why := "the organization's AI app policy uses checks this SDK cannot run in-process (" + strings.Join(missing, ", ") + ")"
	if code == "unknown_field" {
		why = "the organization's AI app policy uses a field this SDK version does not know"
	}
	return "superbased: " + why + "; requests are checked by the organization instead. Upgrade the superbased SDK, or set admission_route=org to make that explicit; see " + docsPolicy
}

// --- local evaluation (2.5) ---------------------------------------------------------

// seamRequest is the request subject a local check reads.
type seamRequest struct {
	Text     string   `json:"text"`
	Service  string   `json:"service"`
	KeyID    string   `json:"key_id"`
	Model    string   `json:"model"`
	Models   []string `json:"models"`
	Provider string   `json:"provider"`
	Tags     []string `json:"tags"`
}

// seamVerdict is a local verdict.
type seamVerdict struct {
	Allowed      bool
	Decision     string
	Severity     string
	Criterion    string
	Reason       string
	Degraded     string
	Mode         string
	RetryAfterMS int64
}

func parseSeamMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off", "disabled":
		return "off"
	case "enforce":
		return "enforce"
	}
	return "observe"
}

func selOne(list []string, v string) bool {
	v = strings.TrimSpace(v)
	if len(list) == 0 || v == "" {
		return true
	}
	for _, x := range list {
		x = strings.TrimSpace(x)
		if x == "*" || strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func selectorApplies(sel *seamSelector, r seamRequest) bool {
	if sel == nil {
		return true
	}
	models := selOne(sel.Models, r.Model)
	for _, m := range r.Models {
		if models {
			break
		}
		if strings.TrimSpace(m) != "" {
			models = selOne(sel.Models, m)
		}
	}
	if !selOne(sel.Services, r.Service) || !selOne(sel.Keys, r.KeyID) || !models {
		return false
	}
	if len(sel.Tags) == 0 || len(r.Tags) == 0 {
		return true
	}
	for _, t := range r.Tags {
		if selOne(sel.Tags, t) {
			return true
		}
	}
	return false
}

func allowMatch(list []string, v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return false
	}
	for _, e := range list {
		e = strings.ToLower(strings.TrimSpace(e))
		if strings.HasSuffix(e, "*") {
			if strings.HasPrefix(v, strings.TrimSuffix(e, "*")) {
				return true
			}
		} else if e == v {
			return true
		}
	}
	return false
}

// rateBucket is rate.per_instance: a token bucket per running process.
type rateBucket struct {
	mu     sync.Mutex
	clock  func() time.Time
	tokens float64
	at     time.Time
	shape  [2]int
	init   bool
}

func newRateBucket(clock func() time.Time) *rateBucket {
	if clock == nil {
		clock = time.Now
	}
	return &rateBucket{clock: clock}
}

// take returns 0 when a token was taken, else the retry in milliseconds:
// the node engine's InstanceRateLimiter + RateResult (the wait truncated to
// nanoseconds, rounded up to milliseconds, at least 1). A rate with no
// requests or no window admits.
func (b *rateBucket) take(requests, window int) int64 {
	if requests <= 0 || window <= 0 {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	rate := float64(requests) / float64(window)
	if !b.init || b.shape != [2]int{requests, window} {
		b.init, b.tokens, b.shape = true, float64(requests), [2]int{requests, window}
	} else {
		b.tokens = math.Min(float64(requests), b.tokens+now.Sub(b.at).Seconds()*rate)
	}
	b.at = now
	if b.tokens >= 1 {
		b.tokens--
		return 0
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	ms := int64(math.Ceil(float64(wait) / float64(time.Millisecond)))
	if ms < 1 {
		ms = 1
	}
	return ms
}

func evaluateSeam(b *seamBody, r seamRequest, bucket *rateBucket) seamVerdict {
	mode := parseSeamMode(b.Mode)
	if mode == "off" {
		return seamVerdict{Allowed: true, Decision: "allow", Severity: "info", Mode: "off"}
	}
	done := func(v seamVerdict) seamVerdict {
		v.Mode = mode
		v.Allowed = mode != "enforce" || v.Decision == "allow" || v.Decision == "flag"
		return v
	}
	if !selectorApplies(b.AppliesTo, r) {
		return done(seamVerdict{Decision: "allow", Severity: "info", Reason: "policy does not apply to this request (applies_to)"})
	}
	if a := b.Allow; a != nil {
		if len(a.Models) > 0 {
			// Every model the call may run on must be allowed; naming none is a deny.
			named := 0
			ok := true
			for _, m := range append([]string{r.Model}, r.Models...) {
				if strings.TrimSpace(m) == "" {
					continue
				}
				named++
				ok = ok && allowMatch(a.Models, m)
			}
			if named == 0 {
				// Its own reason (E2E-13), an end user's text: it names no
				// developer step; the dashboard says to pass the model to admit().
				return done(seamVerdict{Decision: "deny", Severity: "warn", Criterion: "allow.model", Reason: "This request named no model, and this app allows only listed models."})
			}
			if !ok {
				return done(seamVerdict{Decision: "deny", Severity: "warn", Criterion: "allow.model", Reason: "This model is not allowed for this app."})
			}
		}
		if len(a.Providers) > 0 && !allowMatch(a.Providers, r.Provider) {
			return done(seamVerdict{Decision: "deny", Severity: "warn", Criterion: "allow.provider", Reason: "This provider is not allowed for this app."})
		}
	}
	text := strings.TrimSpace(r.Text)
	if n := b.Prefilter.MaxMessageBytes; n > 0 && utf8Len(text) > n {
		return done(seamVerdict{Decision: "deny", Severity: "warn", Criterion: "prefilter.length", Reason: "Request exceeds the maximum allowed length.", Degraded: "prefiltered"})
	}
	// rate.per_instance last, and only for a request nothing refused: a
	// refused request never draws from the bucket (the node engine's order).
	if b.Rate != nil && b.Rate.PerInstance != nil && bucket != nil {
		if retry := bucket.take(b.Rate.PerInstance.Requests, b.Rate.PerInstance.WindowSeconds); retry > 0 {
			return done(seamVerdict{Decision: "deny", Severity: "warn", Criterion: "rate.instance", Reason: "Too many requests from this app instance; retry shortly.", RetryAfterMS: retry})
		}
	}
	v := seamVerdict{Decision: "allow", Severity: "info"}
	if text == "" {
		v.Degraded = "empty-text"
	}
	return done(v)
}

// --- policy verification (2.2) ------------------------------------------------------

type seamBinding struct {
	OrgID   string `json:"org_id"`
	Subject string `json:"subject"`
	Target  string `json:"target,omitempty"`
}

type seamResource struct {
	ID                   string       `json:"id"`
	Version              int64        `json:"version"`
	Family               string       `json:"family"`
	CompilerVersion      string       `json:"compiler_version"`
	Body                 string       `json:"body"`
	BodyHash             string       `json:"body_hash"`
	RequiredCapabilities []string     `json:"required_capabilities"`
	SelectorsJSON        string       `json:"selectors_json"`
	Signature            string       `json:"signature"`
	PublicKey            string       `json:"public_key"`
	Binding              *seamBinding `json:"binding"`
}

type seamPolicyResponse struct {
	Family        string        `json:"family"`
	Service       string        `json:"service"`
	EnvironmentID string        `json:"environment_id"`
	Resource      *seamResource `json:"resource"`
}

// policyCheck is the result of verifying one pull.
type policyCheck struct {
	Status     string
	RejectCode string
	Missing    []string
	Version    int64
	Digest     string
	Judged     bool
	Body       *seamBody
	// Service is the verified bound service (accepted only): the applies_to
	// subject of every local check (finding M1), never the app's own
	// service.name.
	Service string
}

// seamHeld is what the SDK holds from setup for a policy pull: the pinned
// key hash, the organization and the app the key is bound to. The signed
// binding is compared with these, never with the unsigned answer alone.
type seamHeld struct {
	Pin           string
	OrgID         string
	Service       string
	EnvironmentID string
}

// subject is the binding subject the held app names.
func (h seamHeld) subject() string { return sdkAppSubject(h.Service, h.EnvironmentID) }

// seamFamily is the only policy family an SDK pull accepts.
const seamFamily = "admission.input"

var capGrammar = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

func writeLP(buf *bytes.Buffer, s string) {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(s)))
	buf.Write(l[:])
	buf.WriteString(s)
}

func signingMessage(r *seamResource, b *seamBinding) ([]byte, error) {
	seen := map[string]bool{}
	var caps []string
	for _, c := range r.RequiredCapabilities {
		if !capGrammar.MatchString(c) {
			return nil, fmt.Errorf("capability %q fails the grammar", c)
		}
		if !seen[c] {
			seen[c] = true
			caps = append(caps, c)
		}
	}
	sort.Strings(caps)
	var buf bytes.Buffer
	if b != nil {
		buf.WriteString("sbo-policy-resource-v2")
	} else {
		buf.WriteString("sbo-policy-resource-v1")
	}
	for _, f := range []string{r.ID, strconv.FormatInt(r.Version, 10), r.Family, r.CompilerVersion, r.BodyHash, r.SelectorsJSON, strconv.Itoa(len(caps))} {
		writeLP(&buf, f)
	}
	for _, c := range caps {
		writeLP(&buf, c)
	}
	if b != nil {
		writeLP(&buf, b.OrgID)
		writeLP(&buf, b.Subject)
		writeLP(&buf, b.Target)
	}
	return buf.Bytes(), nil
}

func sdkAppSubject(service, env string) string {
	return "sdk-app:" + strings.ToLower(strings.TrimSpace(service)) + "|" + strings.TrimSpace(env)
}

// lastAccepted is the held state for the subject.
type lastAccepted struct {
	Version int64  `json:"version"`
	Digest  string `json:"digest"`
}

// verifyPolicy applies contract 2.2's steps to one 200 answer
// (policy-verify-cases.json). With no pin, org or bound service held, the
// pull is refused (no_pin) before anything is verified.
func verifyPolicy(resp seamPolicyResponse, held seamHeld, last *lastAccepted, advertised []string) policyCheck {
	out := policyCheck{Missing: []string{}}
	r := resp.Resource
	if r == nil {
		out.Status = "none"
		return out
	}
	pin := held.Pin
	if pin == "" || held.OrgID == "" || strings.TrimSpace(held.Service) == "" {
		out.Status, out.RejectCode = "no_pin", "no_pin"
		return out
	}
	sum := sha256.Sum256([]byte(r.Body))
	if hex.EncodeToString(sum[:]) != r.BodyHash {
		out.Status, out.RejectCode = "verify_failed", "body_hash"
		return out
	}
	pub, _ := base64.RawURLEncoding.DecodeString(r.PublicKey)
	ps := sha256.Sum256(pub)
	if hex.EncodeToString(ps[:]) != strings.ToLower(strings.TrimSpace(pin)) {
		out.Status, out.RejectCode = "key_changed", "key_changed"
		return out
	}
	msg, err := signingMessage(r, r.Binding)
	sig, err2 := base64.RawURLEncoding.DecodeString(r.Signature)
	if err != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, msg, sig) {
		out.Status, out.RejectCode = "verify_failed", "signature"
		return out
	}
	// Step 4: the signed binding names the held org and app; the unsigned
	// answer must name that same app (it never chooses the subject).
	b := r.Binding
	subject := held.subject()
	if b == nil || b.OrgID != held.OrgID || b.Subject != subject || b.Target != "" || sdkAppSubject(resp.Service, resp.EnvironmentID) != subject {
		out.Status, out.RejectCode = "verify_failed", "binding"
		return out
	}
	if r.Family != seamFamily || resp.Family != seamFamily {
		out.Status, out.RejectCode = "verify_failed", "family"
		return out
	}
	v1, _ := signingMessage(r, nil)
	ds := sha256.Sum256(v1)
	digest := hex.EncodeToString(ds[:])
	if last != nil && (r.Version < last.Version || (r.Version == last.Version && digest != last.Digest)) {
		out.Status, out.RejectCode = "verify_failed", "version_replay"
		return out
	}
	p := planFor([]byte(r.Body), advertised)
	if p.Outcome == "refuse_policy" {
		out.Status, out.RejectCode, out.Missing = "capability_mismatch", p.RejectCode, p.Missing
		return out
	}
	out.Status, out.Version, out.Digest, out.Judged, out.Body = "accepted", r.Version, digest, p.Outcome == "route_to_org", p.Body
	out.Service = resp.Service
	return out
}

// --- policy client ----------------------------------------------------------------

type seamFetch func(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, http.Header, []byte, error)

// policyClient pulls GET /v1/sdk/policy with ETag and holds the last
// accepted body; a refused delivery keeps it.
type policyClient struct {
	mu      sync.Mutex
	gateway string
	key     string
	pin     string
	held    seamHeld
	fetch   seamFetch
	etag    string
	// floorPath is the on-disk replay floor ("" keeps it in memory only);
	// floor is the highest version accepted for the held subject, read from
	// it at start and raised on every accept (finding L1c).
	floorPath string
	floor     *lastAccepted
	accepted  *policyCheck
	status    string
	reject    string
	missing   []string
	// staleWarned is the newest published version already warned about.
	staleWarned int64
}

func (c *policyClient) version() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.accepted == nil {
		return 0
	}
	return c.accepted.Version
}

func (c *policyClient) refresh(ctx context.Context) string {
	hdr := map[string]string{"Authorization": "Bearer " + c.key, "Accept": "application/json"}
	c.mu.Lock()
	if c.etag != "" {
		hdr["If-None-Match"] = c.etag
	}
	c.mu.Unlock()
	status, h, raw, err := c.fetch(ctx, http.MethodGet, c.gateway+"/v1/sdk/policy?family=admission.input", hdr, nil)
	if err != nil || status != http.StatusOK {
		if status != http.StatusNotModified {
			logf(slog.LevelWarn, "superbased: the AI app policy could not be fetched; requests go to the organization's check until it can (see %s)", docsPolicy)
		}
		return c.status
	}
	var resp seamPolicyResponse
	if json.Unmarshal(raw, &resp) != nil {
		return c.status
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	held := c.held
	held.Pin = c.pin
	res := verifyPolicy(resp, held, c.floor, AdvertisedCapabilities)
	c.status, c.reject, c.missing = res.Status, res.RejectCode, res.Missing
	switch res.Status {
	case "accepted":
		c.accepted, c.etag = &res, h.Get("ETag")
		c.raiseFloor(res.Version, res.Digest)
	case "none":
		c.accepted, c.etag = nil, h.Get("ETag")
	case "no_pin":
		logf(slog.LevelWarn, "%s", noPinWarning)
	case "key_changed":
		logf(slog.LevelWarn, "%s", keyChangedWarning)
	case "capability_mismatch":
		logf(slog.LevelWarn, "%s", refusalMessage(res.RejectCode, res.Missing))
		// A signed delivery this SDK cannot run while an older one stays in
		// force: the organization published a newer version (contract 2.7).
		if pub := resp.Resource.Version; c.accepted != nil && pub > c.accepted.Version && pub > c.staleWarned {
			c.staleWarned = pub
			logf(slog.LevelWarn, "%s", StaleLine(c.accepted.Version, pub))
		}
	}
	if res.Status != "accepted" && res.Status != "none" && c.accepted != nil {
		c.status = res.Status
	}
	return res.Status
}

// newPolicyClient builds the pull client for held, reading the replay floor
// kept next to the credential file (floorPath, "" for none).
func newPolicyClient(gateway, key string, held seamHeld, floorPath string, fetch seamFetch) *policyClient {
	c := &policyClient{gateway: gateway, key: key, pin: held.Pin, held: held, fetch: fetch, status: "none", floorPath: floorPath}
	if held.Pin != "" && held.OrgID != "" && held.Service != "" {
		c.floor = readPolicyFloor(floorPath, policyFloorKey(held.OrgID, held.subject()))
	}
	return c
}

// raiseFloor records an accepted version as the replay floor, in memory and
// on disk (a write that fails keeps the in-memory floor and says so once).
func (c *policyClient) raiseFloor(version int64, digest string) {
	if c.floor != nil && c.floor.Version == version && c.floor.Digest == digest {
		return
	}
	c.floor = &lastAccepted{Version: version, Digest: digest}
	if err := writePolicyFloor(c.floorPath, policyFloorKey(c.held.OrgID, c.held.subject()), *c.floor); err != nil {
		logf(slog.LevelWarn, "superbased: the accepted policy version could not be recorded in %s (%v), so a restart does not remember it; check that folder is writable (see %s)", c.floorPath, err, docsPolicy)
	}
}

// --- lease client (2.3) ------------------------------------------------------------

type seamLease struct {
	LeaseID     string `json:"lease_id"`
	SliceTokens int64  `json:"slice_tokens"`
	SpentTokens int64  `json:"spent_tokens"`
	ExpiresAt   string `json:"expires_at"`
	Enforcement string `json:"enforcement"`
}

type seamLeaseResponse struct {
	RenewMillis int64       `json:"renew_every_ms"`
	SkewMillis  int64       `json:"skew_ms"`
	Leases      []seamLease `json:"leases"`
	StrictCaps  []struct {
		Why string `json:"why"`
	} `json:"strict_caps"`
	Refused []struct {
		Code string `json:"code"`
	} `json:"refused"`
}

// leaseClient holds token-cap slices; check says where a request goes:
// "local", "org" (a strict cap), "deny" (reason) or "allow" with degraded
// lease_unconfirmed.
type leaseClient struct {
	mu        sync.Mutex
	post      func(body map[string]any) *seamLeaseResponse
	instance  string
	clock     func() time.Time
	state     seamLeaseResponse
	renewedAt time.Time
	// confirmed: the org answered an acquire. Until it has (the lease route
	// absent on an older org server, a 503 lease_unavailable, the network),
	// every request goes to the org check, so the app's caps are never
	// decided without the org (contract 2.3); an acquire is retried at most
	// once per renew interval (triedAt).
	confirmed bool
	triedAt   time.Time
}

func newLeaseClient(post func(map[string]any) *seamLeaseResponse, instance string, clock func() time.Time) *leaseClient {
	if clock == nil {
		clock = time.Now
	}
	return &leaseClient{post: post, instance: instance, clock: clock, state: seamLeaseResponse{RenewMillis: 10000, SkewMillis: 2000}}
}

func (l *leaseClient) apply(r *seamLeaseResponse) {
	if r.RenewMillis == 0 {
		r.RenewMillis = l.state.RenewMillis
	}
	if r.SkewMillis == 0 {
		r.SkewMillis = l.state.SkewMillis
	}
	l.state, l.renewedAt = *r, l.clock()
	l.confirmed = true
}

func (l *leaseClient) spent() []map[string]any {
	out := []map[string]any{}
	for _, x := range l.state.Leases {
		out = append(out, map[string]any{"lease_id": x.LeaseID, "spent_tokens": x.SpentTokens})
	}
	return out
}

func (l *leaseClient) acquire() bool {
	l.mu.Lock()
	l.triedAt = l.clock()
	l.mu.Unlock()
	r := l.post(map[string]any{"op": "acquire", "instance_id": l.instance})
	l.mu.Lock()
	defer l.mu.Unlock()
	if r == nil {
		l.confirmed = false
		return false
	}
	l.apply(r)
	return true
}

func (l *leaseClient) renew() bool {
	l.mu.Lock()
	body := map[string]any{"op": "renew", "instance_id": l.instance, "leases": l.spent()}
	l.mu.Unlock()
	r := l.post(body)
	if r == nil {
		return false
	}
	l.mu.Lock()
	l.apply(r)
	l.mu.Unlock()
	return true
}

func (l *leaseClient) release() {
	l.mu.Lock()
	s := l.spent()
	l.state.Leases = nil
	l.mu.Unlock()
	if len(s) > 0 {
		l.post(map[string]any{"op": "release", "instance_id": l.instance, "leases": s})
	}
}

func (l *leaseClient) check() (string, string, string) {
	now := l.clock()
	l.mu.Lock()
	confirmed, retry := l.confirmed, l.triedAt.IsZero() || now.Sub(l.triedAt) >= time.Duration(l.state.RenewMillis)*time.Millisecond
	l.mu.Unlock()
	if !confirmed {
		if !retry || !l.acquire() {
			return "org", "", ""
		}
	}
	l.mu.Lock()
	due := len(l.state.Leases) > 0 && now.Sub(l.renewedAt) >= time.Duration(l.state.RenewMillis)*time.Millisecond
	l.mu.Unlock()
	if due {
		l.renew()
	}
	l.mu.Lock()
	if len(l.state.StrictCaps) > 0 {
		l.mu.Unlock()
		return "org", "", ""
	}
	for _, r := range l.state.Refused {
		if r.Code == "holders_full" {
			l.mu.Unlock()
			return "org", "", ""
		}
	}
	for _, r := range l.state.Refused {
		if r.Code == "cap_exhausted" {
			l.mu.Unlock()
			return "deny", capExhaustedReason, ""
		}
	}
	var expired []seamLease
	exhausted := false
	for _, x := range l.state.Leases {
		t, err := time.Parse(time.RFC3339, x.ExpiresAt)
		if err != nil || !now.Before(t.Add(-time.Duration(l.state.SkewMillis)*time.Millisecond)) {
			expired = append(expired, x)
		}
		exhausted = exhausted || x.SpentTokens >= x.SliceTokens
	}
	l.mu.Unlock()
	if len(expired) > 0 && !l.renew() {
		for _, x := range expired {
			if x.Enforcement == "" || x.Enforcement == "hard" {
				return "deny", leaseExpiredReason, ""
			}
		}
		return "allow", "", "lease_unconfirmed"
	}
	if exhausted {
		l.release()
		if !l.acquire() {
			return "org", "", ""
		}
		l.mu.Lock()
		again := len(l.state.Leases) > 0 || len(l.state.StrictCaps) > 0 || len(l.state.Refused) > 0
		l.mu.Unlock()
		if again {
			return l.check()
		}
	}
	return "local", "", ""
}

func (l *leaseClient) record(tokens int64) {
	if tokens < 0 {
		tokens = 0
	}
	l.mu.Lock()
	for i := range l.state.Leases {
		l.state.Leases[i].SpentTokens += tokens
	}
	l.mu.Unlock()
}

// --- route state --------------------------------------------------------------------

// routeState is the route resolved at Init plus the in-SDK clients.
type routeState struct {
	route, source string
	gateway, key  string
	policy        *policyClient
	bucket        *rateBucket
	lease         *leaseClient
	pulledAt      time.Time
	announced     bool
	announcedVer  int64
	reportedSig   string
	reportedAt    time.Time
	mu            sync.Mutex
}

var (
	routeMu      sync.Mutex
	activeRoute  *routeState
	instanceOnce sync.Once
	instanceID   string
)

const policyRefresh = 60 * time.Second

func seamInstanceID() string {
	instanceOnce.Do(func() {
		var b [8]byte
		_, _ = rand.Read(b[:])
		instanceID = hex.EncodeToString(b[:])
	})
	return instanceID
}

var announcedLines sync.Map

func (st *routeState) announce() {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.announced {
		st.announced = true
		line := AnnounceLine(st.route, st.source, 0)
		if _, seen := announcedLines.LoadOrStore(line, true); !seen || st.policy != nil {
			logf(slog.LevelInfo, "%s", line)
		}
	}
}

// configureRoute resolves and stores the route for p (Init).
func configureRoute(p *plan, env envFunc, argument, pinArgument string) error {
	sdkRoute, pinFile, orgFile, serviceFile, envFile := "", "", "", "", ""
	if p.sdkHeld != nil {
		sdkRoute, pinFile, orgFile = p.sdkHeld.admissionRoute, p.sdkHeld.policyKeyPin, p.sdkHeld.orgID
		serviceFile, envFile = p.sdkHeld.service, p.sdkHeld.environmentID
	}
	envRoute, _ := env(envAdmissionRoute)
	route, source, err := ResolveAdmissionRoute(argument, envRoute, sdkRoute, p.destination, p.source)
	if err != nil {
		return err
	}
	gateway := ""
	if p.onlineReady {
		gateway = p.gatewayURL
	}
	if (route == RouteInSDK || route == RouteOrg) && gateway == "" && source != RouteSourceLegacy {
		return fmt.Errorf("superbased: admission route %s needs the organization's gateway and an SDK key: run superbased-sdk setup, or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY; see %s", route, docsRoute)
	}
	st := &routeState{route: route, source: source, gateway: gateway, key: p.key, bucket: newRateBucket(nil)}
	if route == RouteInSDK {
		pin := strings.TrimSpace(pinArgument)
		if pin == "" {
			pin, _ = env(envPolicyKeyPin)
		}
		if strings.TrimSpace(pin) == "" {
			pin = pinFile
		}
		org, _ := env(envOrgID)
		if strings.TrimSpace(org) == "" {
			org = orgFile
		}
		// The bound app comes as a pair: the environment's, else the file's.
		service, envName := serviceFile, envFile
		if s, _ := env(envBoundService); strings.TrimSpace(s) != "" {
			service = s
			envName, _ = env(envBoundEnvironmentID)
		}
		pin, org = strings.ToLower(strings.TrimSpace(pin)), strings.TrimSpace(org)
		held := seamHeld{Pin: pin, OrgID: org, Service: strings.TrimSpace(service), EnvironmentID: strings.TrimSpace(envName)}
		if w := seamCredentialWarning(held.Pin, held.OrgID, held.Service); w != "" {
			logf(slog.LevelWarn, "%s", w)
			held.Pin = ""
		}
		st.policy = newPolicyClient(gateway, p.key, held, policyFloorPath(sdkFilePath(env, sdkFileGOOS)), seamHTTP)
	}
	routeMu.Lock()
	activeRoute = st
	routeMu.Unlock()
	if source == RouteSourceArgument || source == RouteSourceEnv || source == RouteSourceSDKFile {
		st.announce()
	}
	if (route == RouteEdge || route == RouteBoth) && p.machineWhy != "" {
		// Said once at init, not as a connection error on every admit().
		line := fmt.Sprintf(machineInitWarning, route, p.machineWhy)
		if _, seen := announcedLines.LoadOrStore(line, true); !seen {
			logf(slog.LevelWarn, "%s", line)
		}
	}
	return nil
}

// currentRoute is the route Init configured; before Init, the environment's.
func currentRoute(env envFunc) *routeState {
	routeMu.Lock()
	st := activeRoute
	routeMu.Unlock()
	if st != nil {
		return st
	}
	org, _ := env("SUPERBASED_ORG_URL")
	org = strings.TrimSpace(org)
	dest, src := "", RouteSourceDefault
	if org != "" {
		dest, src = DestinationOnline, "inferred"
	}
	envRoute, _ := env(envAdmissionRoute)
	route, source, err := ResolveAdmissionRoute("", envRoute, "", dest, src)
	if err != nil {
		route, source = RouteNone, RouteSourceDefault
	}
	if route == RouteInSDK {
		route = RouteOrg
	}
	key, _ := env("SUPERBASED_API_KEY")
	// Not stored: before Init the environment decides on every call.
	return &routeState{route: route, source: source, gateway: strings.TrimRight(org, "/"), key: key, bucket: newRateBucket(nil)}
}

func resetRoute() {
	routeMu.Lock()
	activeRoute = nil
	routeMu.Unlock()
	announcedLines.Range(func(k, _ any) bool { announcedLines.Delete(k); return true })
}

var seamHTTP seamFetch = func(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header, raw, err
}

func (st *routeState) leasePost(ctx context.Context) func(map[string]any) *seamLeaseResponse {
	return func(body map[string]any) *seamLeaseResponse {
		raw, _ := json.Marshal(body)
		status, _, out, err := seamHTTP(ctx, http.MethodPost, st.gateway+"/v1/sdk/lease",
			map[string]string{"Authorization": "Bearer " + st.key, "Content-Type": "application/json", "Accept": "application/json"}, raw)
		if err != nil || status != http.StatusOK {
			return nil
		}
		var r seamLeaseResponse
		if json.Unmarshal(out, &r) != nil {
			return nil
		}
		return &r
	}
}

// inSDK runs the local check; ok=false sends the request to the org check.
func (st *routeState) inSDK(ctx context.Context, message string, o AdmitOptions, started time.Time) (Verdict, bool) {
	pol := st.policy
	if pol == nil || pol.pin == "" {
		return Verdict{}, false
	}
	st.mu.Lock()
	due := st.pulledAt.IsZero() || time.Since(st.pulledAt) >= policyRefresh
	if due {
		st.pulledAt = time.Now()
	}
	st.mu.Unlock()
	if due {
		pol.refresh(ctx)
		if v := pol.version(); v > 0 && v != st.announcedVer {
			st.announcedVer = v
			logf(slog.LevelInfo, "%s", AnnounceLine(st.route, st.source, v))
		}
		st.reportState(ctx)
	}
	pol.mu.Lock()
	acc := pol.accepted
	pol.mu.Unlock()
	if acc == nil || acc.Judged {
		return Verdict{}, false
	}
	st.mu.Lock()
	lc := st.lease
	fresh := lc == nil
	if fresh {
		lc = newLeaseClient(st.leasePost(context.WithoutCancel(ctx)), seamInstanceID(), nil)
		st.lease = lc
	}
	st.mu.Unlock()
	if fresh {
		lc.acquire()
	}
	where, reason, degraded := lc.check()
	ms := time.Since(started).Milliseconds()
	switch where {
	case "org":
		return Verdict{}, false
	case "deny":
		return Verdict{Allowed: false, Decision: "deny", Severity: "warn", Criterion: "budget.lease", Reason: reason, Mode: "enforce", LatencyMS: ms}, true
	}
	keyID, _, _ := strings.Cut(st.key, ".")
	r := evaluateSeam(acc.Body, seamRequest{
		// The applies_to subject is the verified bound service (M1), never
		// the app's own service.name.
		Text: message, Service: acc.Service, KeyID: keyID, Model: o.Model, Models: o.Models, Provider: o.Provider, Tags: o.Tags,
	}, st.bucket)
	if r.Degraded == "" {
		r.Degraded = degraded
	}
	return Verdict{
		Allowed: r.Allowed, Decision: r.Decision, Severity: r.Severity, Criterion: r.Criterion, Reason: r.Reason,
		Mode: r.Mode, Degraded: r.Degraded, RetryAfterMS: r.RetryAfterMS, LatencyMS: ms,
	}, true
}

// --- policy state report (2.4) ------------------------------------------------------

// stateReportEvery bounds an unchanged report to one an hour.
const stateReportEvery = time.Hour

// stateReport is the POST /v1/sdk/policy/state body (contract 2.4).
func (st *routeState) stateReport() map[string]any {
	out := map[string]any{
		"family": "admission.input", "instance_id": seamInstanceID(), "route": st.route, "route_source": st.source,
		"applied_version": int64(0), "status": "none", "capabilities": append([]string(nil), AdvertisedCapabilities...),
		"sdk_lang": "go", "sdk_version": Version,
	}
	if pol := st.policy; pol != nil {
		pol.mu.Lock()
		out["status"] = pol.status
		if pol.accepted != nil {
			out["applied_version"], out["applied_digest"] = pol.accepted.Version, pol.accepted.Digest
		}
		if pol.reject != "" && pol.status != "accepted" && pol.status != "none" {
			out["reject_code"] = pol.reject
		}
		if len(pol.missing) > 0 {
			out["missing_capabilities"] = append([]string(nil), pol.missing...)
		}
		pol.mu.Unlock()
	}
	return out
}

// reportState sends the state report on a status or version change and at
// most once an hour otherwise, off the request path. Only with a gateway and
// a key (an edge or unconfigured route has no one to tell).
func (st *routeState) reportState(ctx context.Context) {
	if st.gateway == "" || st.key == "" {
		return
	}
	body := st.stateReport()
	sig := fmt.Sprint(body["status"], "|", body["applied_version"], "|", body["reject_code"])
	st.mu.Lock()
	if sig == st.reportedSig && time.Since(st.reportedAt) < stateReportEvery {
		st.mu.Unlock()
		return
	}
	st.reportedSig, st.reportedAt = sig, time.Now()
	st.mu.Unlock()
	raw, _ := json.Marshal(body)
	send := seamHTTP
	go func() {
		// A report that cannot be sent is retried at the next change or hour.
		_, _, _, _ = send(context.WithoutCancel(ctx), http.MethodPost, st.gateway+"/v1/sdk/policy/state",
			map[string]string{"Authorization": "Bearer " + st.key, "Content-Type": "application/json", "Accept": "application/json"}, raw)
	}()
}

// --- lease draw -------------------------------------------------------------------------

// drawFromSpan draws a finished LLM span's tokens from the held slices: its
// gen_ai.usage.total_tokens, else input + output. Spans the SDK's SetUsage
// and auto-instrumentation write both reach here.
func drawFromSpan(attrs []attribute.KeyValue) {
	routeMu.Lock()
	st := activeRoute
	routeMu.Unlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	l := st.lease
	st.mu.Unlock()
	if l == nil {
		return
	}
	var total, in, out int64
	hasTotal := false
	for _, a := range attrs {
		switch string(a.Key) {
		case keyTotalTokens:
			total, hasTotal = a.Value.AsInt64(), true
		case keyInputTokens:
			in = a.Value.AsInt64()
		case keyOutputTokens:
			out = a.Value.AsInt64()
		}
	}
	if !hasTotal {
		total = in + out
	}
	if total > 0 {
		l.record(total)
	}
}

// releaseLeases settles the held slices at what was spent (Shutdown).
func releaseLeases() {
	routeMu.Lock()
	st := activeRoute
	routeMu.Unlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	l := st.lease
	st.mu.Unlock()
	if l != nil {
		l.release()
	}
}

// seamCredentialWarning is the warning for an in-SDK route missing its pin,
// org id or bound service ("" when all are set). Any missing, the policy
// pull refuses (no_pin) and requests go to the organization: the binding
// check is never skipped.
func seamCredentialWarning(pin, orgID, service string) string {
	switch {
	case pin == "":
		return noPinWarning
	case orgID == "":
		return noOrgIDWarning
	case strings.TrimSpace(service) == "":
		return noServiceWarning
	}
	return ""
}
