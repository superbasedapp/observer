package detectors

// ReasonDetectorUnavailable is the refusal reason (and finding category) of
// an external criterion whose detector could not decide (timeout, error,
// refused destination, oversize input, disabled or missing detector) under a
// closed fail mode.
const ReasonDetectorUnavailable = "detector_unavailable"

// Outcome is how one detector call ended.
type Outcome string

// The outcomes.
const (
	// OutcomeOK: the detector answered and its answer was read.
	OutcomeOK Outcome = "ok"
	// OutcomeTimeout: the call's deadline passed.
	OutcomeTimeout Outcome = "timeout"
	// OutcomeError: a network or vendor error, a non-2xx answer, or an
	// answer that could not be read.
	OutcomeError Outcome = "error"
	// OutcomeRefused: the call was never sent (a destination the
	// public-only dialer refused, an input over the limits, a missing or
	// disabled detector, no credential).
	OutcomeRefused Outcome = "refused"
)

// FailAction is what a failed call does to its criterion.
type FailAction string

// The fail actions.
const (
	// FailDeny refuses the request with ReasonDetectorUnavailable.
	FailDeny FailAction = "deny"
	// FailPass admits the request as far as this criterion goes; the miss
	// is counted and must be reported as not enforced.
	FailPass FailAction = "pass"
)

// failRule is one row of the fail-mode table.
type failRule struct {
	failMode string
	strict   *bool
	action   FailAction
}

var (
	isTrue  = true
	isFalse = false
)

// failRules is the fail-mode table, walked top-down: the criterion's (else
// the detector's) fail mode decides; "" falls back to the policy's strict
// (TestFailModeTable has one case per row).
var failRules = []failRule{
	{FailModeClosed, nil, FailDeny},
	{FailModeOpen, nil, FailPass},
	{"", &isTrue, FailDeny},
	{"", &isFalse, FailPass},
}

// EffectiveFailMode is the fail mode that applies: the criterion's when set,
// else the detector's ("" when neither is, so the policy's strict decides).
func EffectiveFailMode(criterion, detector string) string {
	if criterion != "" {
		return criterion
	}
	return detector
}

// OnFailure is the fail-mode table's answer for a failed call (any outcome
// but OutcomeOK). An unknown fail mode fails closed.
func OnFailure(failMode string, strict bool) FailAction {
	for _, r := range failRules {
		if r.failMode != failMode {
			continue
		}
		if r.strict != nil && *r.strict != strict {
			continue
		}
		return r.action
	}
	return FailDeny
}
