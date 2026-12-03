package availwork

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/availcompose"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/components"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// Defaults.
const (
	// DefaultMaxSignAttempts bounds how often one issue asks the signer
	// again after a version_not_newer answer.
	DefaultMaxSignAttempts = 4
	// DefaultMaxFailures is how many passes in a row one request may fail
	// (signer or store unreachable) before it is marked failed.
	DefaultMaxFailures = 5
)

// IssueStore is the issuer's store seam (*store.Store bound to sbci_worker).
type IssueStore interface {
	PendingAvailabilityIssue(ctx context.Context) (store.AvailabilityIssueRequest, error)
	AvailabilityInputsForIssue(ctx context.Context) ([]store.AvailabilityInputRow, error)
	LatestAvailabilityDocument(ctx context.Context) (pc.AvailabilityDocument, error)
	DocumentVersionFloor(ctx context.Context, kind pc.DocumentKind, scope string) (int64, error)
	IssueAvailabilityDocument(ctx context.Context, requestID string, doc pc.AvailabilityDocument, issuedBy string, issuedAt time.Time) error
	FinishAvailabilityIssue(ctx context.Context, requestID, state, errorClass, errorDetail string, now time.Time) error
}

// Signer signs an availability body at a version (the document signer's
// sign_document for kind availability). An error wrapping
// platformcontract.ErrVersionNotNewer means it already signed that version
// or a later one.
type Signer interface {
	SignAvailability(ctx context.Context, version int64, body []byte) (sig []byte, keyID string, err error)
}

// SignRefusedError is the signer's refusal of a body, with the reason it
// gave (signerd.RefusalReason: the decode or Validate error's shape, never
// document content). The worker's signer adapter returns it; a refusal is
// final, so the request fails at once instead of after MaxFailures passes.
type SignRefusedError struct {
	// Reason is the signer's reason ("" from a signer that gives none).
	Reason string
}

// Error implements error.
func (e *SignRefusedError) Error() string {
	if e.Reason == "" {
		return "availwork: the signer refused the body"
	}
	return "availwork: the signer refused the body: " + e.Reason
}

// SignFailedError is a signing failure other than a refusal, with a code
// from a fixed vocabulary: the signer's wire code when it answered one
// (no_key, internal, version_not_newer...), else the adapter's code for no
// answer (signerd.NoAnswerCode). The worker's signer adapter returns it.
// Code is what the request stores; Err is never stored, only unwrapped.
type SignFailedError struct {
	// Code names the failure ([a-z0-9_], see failureCode).
	Code string
	// Err is the failure itself.
	Err error
}

// Error implements error.
func (e *SignFailedError) Error() string {
	if e.Err == nil {
		return "availwork: signing failed: " + e.Code
	}
	return "availwork: signing failed: " + e.Code + ": " + e.Err.Error()
}

// Unwrap returns the failure, so errors.Is still finds version_not_newer.
func (e *SignFailedError) Unwrap() error { return e.Err }

// BuildCheck is what the issuer learns of the document signer's build
// against the worker's own (release v1.48.0 fix 1, decision L-452): a
// signer left behind by a roll refuses bodies its older build cannot decode.
type BuildCheck struct {
	// Signer and Worker are the two builds for a person
	// ("1.48.0 (3f2a9c...)"; signerd.Build.String).
	Signer, Worker string
	// Current is true when the signer runs the worker's build.
	Current bool
}

// SignerFunc adapts a function to Signer.
type SignerFunc func(ctx context.Context, version int64, body []byte) ([]byte, string, error)

// SignAvailability implements Signer.
func (f SignerFunc) SignAvailability(ctx context.Context, version int64, body []byte) ([]byte, string, error) {
	return f(ctx, version, body)
}

// IssuerConfig configures an Issuer. Store, Signer and Keys are required.
type IssuerConfig struct {
	Store  IssueStore
	Signer Signer
	// Keys verifies every signed envelope before it is stored: the keys
	// every host verifies under. The worker passes the compiled-in
	// availability keys when the build has any (hosts prefer them,
	// orgavail.HostAvailabilityKeys), else the signer's published
	// availability keys.
	Keys pc.KeySet
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// MaxSignAttempts bounds the signer retries (0: DefaultMaxSignAttempts).
	MaxSignAttempts int
	// MaxFailures bounds the failed passes of one request (0:
	// DefaultMaxFailures).
	MaxFailures int
	// Compose is the composer's options (availcompose.Options: the except
	// reach, off by default, so an except row fails the request
	// invalid_inputs and nothing signed carries one).
	Compose availcompose.Options
	// SignerBuild, when set, is asked on each pass that has a request to
	// sign which build the signer runs. A signing failure under a signer
	// that is not Current fails the request signer_out_of_date with both
	// builds in its detail (not "sign" after MaxFailures passes). An error
	// (signer unreachable) leaves the pass as before.
	SignerBuild func(ctx context.Context) (BuildCheck, error)
}

// Issuer carries out availability issue requests. One Issuer runs in one
// worker; the store keeps two workers from issuing one request twice.
type Issuer struct {
	cfg      IssuerConfig
	failures map[string]int
}

// NewIssuer builds an Issuer.
func NewIssuer(cfg IssuerConfig) (*Issuer, error) {
	if cfg.Store == nil || cfg.Signer == nil || len(cfg.Keys) == 0 {
		return nil, errors.New("availwork.NewIssuer: Store, Signer and Keys are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxSignAttempts <= 0 {
		cfg.MaxSignAttempts = DefaultMaxSignAttempts
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = DefaultMaxFailures
	}
	return &Issuer{cfg: cfg, failures: map[string]int{}}, nil
}

// Outcome is what one IssueOnce did.
type Outcome string

// Outcomes.
const (
	// OutcomeIdle: no request is pending.
	OutcomeIdle Outcome = "idle"
	// OutcomeIssued: a new envelope was signed and stored.
	OutcomeIssued Outcome = "issued"
	// OutcomeStale: the request was refused as stale (error class says why).
	OutcomeStale Outcome = "stale"
	// OutcomeFailed: the request was marked failed.
	OutcomeFailed Outcome = "failed"
	// OutcomeRetry: this pass failed; the request stays pending.
	OutcomeRetry Outcome = "retry"
)

// Stale and failed error classes (availability_issue_requests.error_class).
const (
	ClassInputsChanged = "inputs_changed"
	ClassVersionMoved  = "version_moved"
	ClassNothingToDo   = "nothing_to_issue"
	ClassInvalidInputs = "invalid_inputs"
	ClassCompose       = "compose"
	ClassSign          = "sign"
	ClassVerify        = "verify"
	ClassStore         = "store"
	// ClassSignerOutOfDate: signing failed and the document signer runs
	// another build than the worker (the detail names both); the operator
	// installs the signer from the rolled image (runbook section 5).
	ClassSignerOutOfDate = "signer_out_of_date"
	// ClassSignRefused: the signer refused the body (the detail carries its
	// reason) while it runs the worker's build.
	ClassSignRefused = "sign_refused"
)

// staleRule is one row of the staleness table, walked top down before a
// request is signed: the first match refuses it with its class.
type staleRule struct {
	class string
	stale func(f issueFacts) bool
}

// issueFacts is what the issuer read for one request.
type issueFacts struct {
	req      store.AvailabilityIssueRequest
	digest   string
	base     int64
	prev     *pc.AvailabilityBody
	composed availcompose.Composed
}

var staleRules = []staleRule{
	{class: ClassInputsChanged, stale: func(f issueFacts) bool { return f.digest != f.req.InputsDigest }},
	{class: ClassVersionMoved, stale: func(f issueFacts) bool { return f.base != f.req.BaseVersion }},
	{class: ClassNothingToDo, stale: func(f issueFacts) bool {
		return len(f.composed.Problems) == 0 && len(availcompose.Diff(f.prev, &f.composed.Body)) == 0
	}},
}

// IssueOnce carries out the pending request, if any.
func (i *Issuer) IssueOnce(ctx context.Context) (Outcome, error) {
	req, err := i.cfg.Store.PendingAvailabilityIssue(ctx)
	if errors.Is(err, store.ErrNotFound) {
		// A request finished elsewhere (cancelled by staff) leaves no
		// failure count behind.
		clear(i.failures)
		return OutcomeIdle, nil
	}
	if err != nil {
		return OutcomeRetry, fmt.Errorf("availwork.IssueOnce: pending: %w", err)
	}
	out, err := i.issue(ctx, req)
	if out == OutcomeRetry {
		i.failures[req.RequestID]++
		if i.failures[req.RequestID] >= i.cfg.MaxFailures {
			class := ClassSign
			if errors.Is(err, errStoreStep) {
				class = ClassStore
			}
			detail := fmt.Sprintf("%d passes failed; the last: %s", i.failures[req.RequestID], failureCode(err))
			if ferr := i.finish(ctx, req, store.IssueStateFailed, class, detail); ferr != nil {
				return OutcomeRetry, errors.Join(err, ferr)
			}
			delete(i.failures, req.RequestID)
			return OutcomeFailed, err
		}
		return OutcomeRetry, err
	}
	delete(i.failures, req.RequestID)
	return out, err
}

// errStoreStep marks a retryable failure of a store read or write.
var errStoreStep = errors.New("availwork: store step failed")

func (i *Issuer) finish(ctx context.Context, req store.AvailabilityIssueRequest, state, class, detail string) error {
	err := i.cfg.Store.FinishAvailabilityIssue(ctx, req.RequestID, state, class, detail, i.cfg.Now())
	if err != nil && !errors.Is(err, store.ErrIssueNotPending) {
		return fmt.Errorf("availwork: finish %s: %w", req.RequestID, err)
	}
	return nil
}

func (i *Issuer) issue(ctx context.Context, req store.AvailabilityIssueRequest) (Outcome, error) {
	now := i.cfg.Now()
	f, err := i.read(ctx, req, now)
	if err != nil {
		return OutcomeRetry, err
	}
	for _, r := range staleRules {
		if r.stale(f) {
			return OutcomeStale, i.finish(ctx, req, store.IssueStateStale, r.class, "")
		}
	}
	if len(f.composed.Problems) > 0 {
		return OutcomeFailed, i.finish(ctx, req, store.IssueStateFailed, ClassInvalidInputs, "")
	}
	floor, err := i.cfg.Store.DocumentVersionFloor(ctx, pc.KindAvailability, pc.AvailabilityScope)
	if err != nil {
		return OutcomeRetry, fmt.Errorf("availwork: version floor: %w: %w", errStoreStep, err)
	}
	last := max(f.base, floor)
	build, known := i.signerBuild(ctx)
	doc, err := i.sign(ctx, max(last+1, now.Unix()), f.composed.JSON)
	if err != nil {
		if class, detail, final := signFailure(err, build, known); final {
			return OutcomeFailed, errors.Join(err, i.finish(ctx, req, store.IssueStateFailed, class, detail))
		}
		return OutcomeRetry, err
	}
	if err := Verify(doc, i.cfg.Keys, last); err != nil {
		return OutcomeFailed, errors.Join(fmt.Errorf("availwork: the signed envelope does not verify: %w", err),
			i.finish(ctx, req, store.IssueStateFailed, ClassVerify, ""))
	}
	switch err := i.cfg.Store.IssueAvailabilityDocument(ctx, req.RequestID, doc, req.RequestedBy, now); {
	case err == nil:
		return OutcomeIssued, nil
	case errors.Is(err, pc.ErrVersionNotNewer):
		return OutcomeStale, i.finish(ctx, req, store.IssueStateStale, ClassVersionMoved, "")
	case errors.Is(err, store.ErrIssueNotPending):
		return OutcomeStale, nil
	default:
		return OutcomeRetry, fmt.Errorf("availwork: store: %w: %w", errStoreStep, err)
	}
}

// signerBuild asks SignerBuild, when set; known is false when it is not set
// or the signer did not answer.
func (i *Issuer) signerBuild(ctx context.Context) (BuildCheck, bool) {
	if i.cfg.SignerBuild == nil {
		return BuildCheck{}, false
	}
	b, err := i.cfg.SignerBuild(ctx)
	if err != nil {
		return BuildCheck{}, false
	}
	return b, true
}

// signFailure classifies a signing failure: final (the request fails now,
// with a class and a detail for the console) or not (the pass is retried).
// Rows top down: a signer of another build, then a refusal. The detail
// carries the refusal's reason or the failure's code (failureCode), never
// the error's text.
func signFailure(err error, build BuildCheck, known bool) (class, detail string, final bool) {
	var refusal *SignRefusedError
	refusedNow := errors.As(err, &refusal)
	reason := ""
	if refusedNow {
		reason = "refused: " + refusal.Reason
		if refusal.Reason == "" {
			reason = "refused (the signer gave no reason)"
		}
	}
	switch {
	case known && !build.Current:
		detail = "signer build " + build.Signer + ", worker build " + build.Worker
		if reason == "" {
			reason = "signer out of date; signing failed: " + failureCode(err)
		}
		return ClassSignerOutOfDate, detail + "; " + reason, true
	case refusedNow:
		return ClassSignRefused, reason, true
	}
	return "", "", false
}

// failureCodeRules name a failure for a request's detail, walked top down;
// the first match wins. Each code is fixed text: an error's own text may
// carry a path, an address or a value, and is never stored.
var failureCodeRules = []struct {
	code  string
	match func(error) bool
}{
	{"store", func(err error) bool { return errors.Is(err, errStoreStep) }},
	{"refused", func(err error) bool { var r *SignRefusedError; return errors.As(err, &r) }},
	{"timeout", func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }},
	{"canceled", func(err error) bool { return errors.Is(err, context.Canceled) }},
	{"version_not_newer", func(err error) bool { return errors.Is(err, pc.ErrVersionNotNewer) }},
}

// failureCode is a failure's code: a failureCodeRules row, else a
// SignFailedError's own code (cut to [a-z0-9_], at most 32 characters),
// else "unclassified".
func failureCode(err error) string {
	for _, r := range failureCodeRules {
		if r.match(err) {
			return r.code
		}
	}
	var f *SignFailedError
	if errors.As(err, &f) {
		if c := codeToken(f.Code); c != "" {
			return c
		}
	}
	return "unclassified"
}

// codeToken keeps [a-z0-9_] of s, at most 32 characters.
func codeToken(s string) string {
	b := make([]byte, 0, 32)
	for i := 0; i < len(s) && len(b) < 32; i++ {
		if c := s[i]; c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' {
			b = append(b, c)
		}
	}
	return string(b)
}

// read gathers the facts the staleness table and the composer need.
func (i *Issuer) read(ctx context.Context, req store.AvailabilityIssueRequest, now time.Time) (issueFacts, error) {
	rows, err := i.cfg.Store.AvailabilityInputsForIssue(ctx)
	if err != nil {
		return issueFacts{}, fmt.Errorf("availwork: inputs: %w: %w", errStoreStep, err)
	}
	inputs := InputsFromRows(rows)
	f := issueFacts{req: req, digest: availcompose.Digest(inputs)}
	latest, err := i.cfg.Store.LatestAvailabilityDocument(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return issueFacts{}, fmt.Errorf("availwork: latest envelope: %w: %w", errStoreStep, err)
	default:
		f.base = latest.Version
		if b, derr := availcompose.DecodeBody(latest.Body); derr == nil {
			f.prev = &b
		}
	}
	f.composed, err = availcompose.ComposeWith(inputs, now, i.cfg.Compose)
	if err != nil {
		// A rule across rows that the rows alone pass: report it as a
		// problem rather than retry forever.
		f.composed = availcompose.Composed{Problems: []availcompose.Problem{{Section: "body", Key: "-", Reason: err.Error()}}}
	}
	return f, nil
}

// sign asks the signer for version, bumping it after each version_not_newer
// answer, at most MaxSignAttempts times.
func (i *Issuer) sign(ctx context.Context, version int64, body []byte) (pc.AvailabilityDocument, error) {
	var err error
	for range i.cfg.MaxSignAttempts {
		var sig []byte
		var keyID string
		sig, keyID, err = i.cfg.Signer.SignAvailability(ctx, version, body)
		if err == nil {
			return pc.AvailabilityDocument{Version: version, Body: body, Signature: sig, KeyID: keyID}, nil
		}
		if !errors.Is(err, pc.ErrVersionNotNewer) {
			break
		}
		version++
	}
	return pc.AvailabilityDocument{}, fmt.Errorf("availwork: sign: %w", err)
}

// Verify checks a signed envelope the way a pooled host accepts one
// (orgavail.AcceptEnvelope), stricter where the issuer must be: the
// signature under keys and the version above last, then the body decoded
// strictly, its rules, and the catalog's with no unknown component.
func Verify(doc pc.AvailabilityDocument, keys pc.KeySet, last int64) error {
	if err := pc.VerifyAvailability(doc, keys, last); err != nil {
		return err
	}
	b, err := availcompose.DecodeBody(doc.Body)
	if err != nil {
		return err
	}
	return components.CheckEnvelope(b)
}

// InputsFromRows turns stored inputs into the composer's inputs.
func InputsFromRows(rows []store.AvailabilityInputRow) []availcompose.Input {
	out := make([]availcompose.Input, 0, len(rows))
	for _, r := range rows {
		out = append(out, availcompose.Input{Section: r.Section, Key: r.Key, Value: r.Value, Reason: r.Reason, Author: r.Author})
	}
	return out
}
