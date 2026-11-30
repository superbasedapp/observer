package availcompose

import (
	"fmt"
	"slices"
	"strings"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// EnvExceptReach is the environment variable both the staff process and the
// worker read for Options.ExceptReach: "on" allows the except reach, "off"
// or unset refuses it. Any other value refuses to start.
const EnvExceptReach = "SBCI_AVAILABILITY_EXCEPT_REACH"

// Options are the issuer's switches over what the composer may emit. The
// zero value is the safe default.
type Options struct {
	// ExceptReach allows the components reach "except" (lane AIGW-A, the
	// per-org deny list of a component that is on by default). Off by
	// default: a host built before pc.ReachExcept refuses an envelope that
	// carries it as a whole and keeps the one in force, so one except row
	// would freeze every later availability change on that host, and no host
	// reports its build to the control plane, so the issuer cannot tell when
	// every host knows the value. While off, Compose reports an except row as
	// a problem (nothing signed carries one) and Toggle refuses a change that
	// would write one. Staff turn it on (EnvExceptReach=on on the staff and
	// worker processes) only after every pooled host runs a build that knows
	// the value (docs/aigateway-runbook.md "Rolling the except reach").
	ExceptReach bool
}

// exceptWords is ParseExceptReach's table.
var exceptWords = map[string]bool{"": false, "off": false, "on": true}

// ParseExceptReach reads EnvExceptReach's value: "on" is true, "off" or ""
// false, anything else an error (a typo never turns it on or off silently).
func ParseExceptReach(v string) (bool, error) {
	on, ok := exceptWords[strings.ToLower(strings.TrimSpace(v))]
	if !ok {
		return false, fmt.Errorf("availcompose: %s=%q must be on or off", EnvExceptReach, v)
	}
	return on, nil
}

// exceptOff is the reason an except row is refused while
// Options.ExceptReach is off.
const exceptOff = "the except reach is turned off for this issuer (" + EnvExceptReach + "): a host built before it refuses the whole envelope, so it is turned on only after every pooled host runs a build that knows it; use named or off until then"

// exceptRefused reports whether opts refuses the reach r.
func (o Options) exceptRefused(r pc.Reach) bool { return r == pc.ReachExcept && !o.ExceptReach }

// refusedReach reports whether a checked row carries a components reach
// opts refuses.
func refusedReach(row pc.AvailabilityBody, opts Options) bool {
	for _, c := range row.Components {
		if opts.exceptRefused(c.Reach) {
			return true
		}
	}
	return false
}

// storedExceptReason is the Problem reason for a stored components row that
// holds the except reach while Options.ExceptReach is off (review of
// fix/w4-gw-review, item 1). Nothing is issued while it stands: leaving the
// row out is not safe, because a component with no row falls back to its
// launch floor, which offers a default-on component to the very orgs the row
// denies, and writing it as off would take the component from every org. So
// the reason names the row and both fixes, and the envelope in force stays.
func storedExceptReason(component string, orgs []string) string {
	return fmt.Sprintf("this row holds the except reach (%s off for %d org(s): %s) while %s is off, so no envelope is issued until it changes; "+
		"leaving the row out would offer %s to those orgs again, so the issuer will not. Fix: turn %s on (on the staff and worker processes) once every pooled host runs a build that knows except "+
		"(docs/aigateway-runbook.md \"Rolling the except reach\"), or rewrite the row as named or off, or delete it "+
		"(PUT or DELETE /staff/api/availability/components/%s, or turn each org back on from its Components page)",
		component, len(orgs), strings.Join(orgs, ", "), EnvExceptReach, component, EnvExceptReach, component)
}

// CheckInputReach refuses, with Options.ExceptReach off, a components input
// whose value carries the except reach: the staff route's PUT and the store
// seam both call it, so no write path stores a row the issuer would refuse.
// The error wraps ErrInvalidInput. A value that does not decode is left to
// ValidateInput.
func CheckInputReach(section, key string, value []byte, opts Options) error {
	if section != SectionComponents {
		return nil
	}
	var v reachValue
	if err := decodeStrict(value, &v); err != nil {
		return nil
	}
	if opts.exceptRefused(v.Reach) {
		return fmt.Errorf("%w: %s/%s: %s", ErrInvalidInput, section, key, exceptOff)
	}
	return nil
}

// shrinksExcept reports whether next is an except list that keeps only orgs
// current already denied, and fewer of them: a step toward removing a stored
// except row, which the toggle allows while Options.ExceptReach is off so
// staff can turn orgs back on one at a time.
func shrinksExcept(current []byte, next reachValue) bool {
	if current == nil || next.Reach != pc.ReachExcept {
		return false
	}
	var cur reachValue
	if err := decodeStrict(current, &cur); err != nil || cur.Reach != pc.ReachExcept || len(next.Orgs) >= len(cur.Orgs) {
		return false
	}
	for _, o := range next.Orgs {
		if !slices.Contains(cur.Orgs, o) {
			return false
		}
	}
	return true
}

// refusedRowReason is the Problem reason for a checked row refusedReach
// flags: storedExceptReason for its except component.
func refusedRowReason(row pc.AvailabilityBody) string {
	for _, c := range row.Components {
		if c.Reach == pc.ReachExcept {
			return storedExceptReason(c.Component, c.Orgs)
		}
	}
	return exceptOff
}
