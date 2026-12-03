package availcompose

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/marmutapp/superbased-observer/internal/components"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// orgComponentIDs is the table of components the staff console turns on or
// off for one org. A row must be a catalog component that an envelope may
// open to named orgs in pooled (components.ReachPooledOffer) and that is not
// core (TestOrgComponentsArePerOrgOffers). Its default is the pooled launch
// floor's: org.security (lane SR-17) is off unless staff name the org;
// org.aigateway, the hosted AI gateway (L-172), is on the floor since lane
// AIGW-A, so it is on for every org its plan entitles and staff switch it off
// for one org with an except reach (the per-org deny list).
var orgComponentIDs = []string{"org.security", "org.aigateway"}

// OrgComponent is one per-org component the console controls.
type OrgComponent struct {
	// ID is the catalog component id.
	ID string `json:"component"`
	// Title is the catalog title.
	Title string `json:"title"`
	// DefaultOn is whether the component is on the pooled launch floor: on
	// for every org unless staff turn it off for one (true), or off unless
	// staff turn it on (false).
	DefaultOn bool `json:"default_on"`
}

// OrgComponents returns the per-org component table, with catalog titles.
// An id this build's catalog does not know is left out.
func OrgComponents() []OrgComponent {
	out := make([]OrgComponent, 0, len(orgComponentIDs))
	for _, id := range orgComponentIDs {
		if c, ok := components.Get(id); ok {
			out = append(out, OrgComponent{ID: id, Title: c.Title, DefaultOn: onFloor(id)})
		}
	}
	return out
}

// IsOrgComponent reports whether id is in the per-org component table.
func IsOrgComponent(id string) bool { return slices.Contains(orgComponentIDs, id) }

// Offered reports whether body offers component to org on a pooled host: the
// host's own layer-2 evaluation (components.EvaluateAvailability) over the
// component's catalog row, with no cohort (cohort membership is the host's
// to know). A nil body is "no envelope issued yet": the launch floor.
// Entitlement (layer 3) is the org's plan, not this envelope's.
func Offered(body *pc.AvailabilityBody, component, org string) bool {
	c, ok := components.Get(component)
	if !ok {
		return false
	}
	av := components.EvaluateAvailability(body, components.ShapePooled, components.Subject{Org: org}, []components.Component{c})
	return av != nil && slices.Contains(av.Allow, component)
}

// onFloor reports whether component runs on the pooled launch floor.
func onFloor(component string) bool {
	c, ok := components.Get(component)
	return ok && slices.Contains(components.PooledFloor([]components.Component{c}), component)
}

// ErrToggle marks a toggle the console cannot express for one org; its
// message says where to change it instead.
var ErrToggle = errors.New("availcompose: this change cannot be made for one org")

// toggleAction is what a toggle rule does.
type toggleAction int

const (
	// actAdd puts the org in the named list (a new named row if needed).
	actAdd toggleAction = iota + 1
	// actRemove takes the org out of the named list (the row goes when the
	// list empties: the component is off at the floor).
	actRemove
	// actDeny puts the org in the except list (a new except row if needed).
	actDeny
	// actUndeny takes the org out of the except list (the row goes when the
	// list empties: the component is on at the floor).
	actUndeny
	// actNone changes nothing (the org is already in that state).
	actNone
	// actRefuse cannot be done per org.
	actRefuse
)

// toggleRule is one row of the toggle table: for a stored reach ("" = no
// row) and a wanted state, the action (floor: whether the component is on
// the launch floor; nil matches both).
type toggleRule struct {
	reach  pc.Reach
	on     bool
	floor  *bool
	action toggleAction
	why    string
}

var (
	yes = true
	no  = false
)

// toggleRules is THE toggle table, walked top down, first match wins. A
// component off at the floor is switched with a named reach (an allow
// list), one on at the floor with an except reach (a deny list) and NEVER a
// named one (L-453, operator 2026-12-03: "default ON for all, not named
// alone"; every per-org component on the floor is
// components.DefaultOnForAll, so a host reads its named row as the floor,
// TestFloorOrgComponentsAreDefaultOnForAll). toggle refuses any result that
// would name a floor component (TestToggleNeverNamesAFloorComponent).
var toggleRules = []toggleRule{
	{reach: pc.ReachCohort, on: true, action: actRefuse, why: "the component's reach is a cohort; change it on the Availability page"},
	{reach: pc.ReachCohort, on: false, action: actRefuse, why: "the component's reach is a cohort; change it on the Availability page"},
	{reach: pc.ReachNamed, on: true, floor: &no, action: actAdd},
	{reach: pc.ReachNamed, on: false, floor: &no, action: actRemove},
	// A named row on a floor component (the pre-roll beta list) reads as the
	// floor: every org is on, and off for one org is a deny-list entry that
	// replaces the named row.
	{reach: pc.ReachNamed, on: true, floor: &yes, action: actNone},
	{reach: pc.ReachNamed, on: false, floor: &yes, action: actDeny},
	{reach: pc.ReachOff, on: true, floor: &no, action: actAdd, why: "replaces the platform-wide off with this org alone"},
	{reach: pc.ReachOff, on: true, floor: &yes, action: actRefuse, why: "the component is off for every org, and a default-on component is never opened to one org alone (a named allow list); remove the off row on the Availability page to turn it back on for every org, then turn single orgs off here"},
	{reach: pc.ReachOff, on: false, action: actNone},
	// An except reach on the floor: the deny list.
	{reach: pc.ReachExcept, on: true, floor: &yes, action: actUndeny},
	{reach: pc.ReachExcept, on: false, floor: &yes, action: actDeny},
	// Off the floor an except reach is off for every org: on names the org.
	{reach: pc.ReachExcept, on: true, floor: &no, action: actAdd, why: "replaces the except list with this org alone"},
	{reach: pc.ReachExcept, on: false, floor: &no, action: actNone},
	// No row, or the stage default: the launch floor decides.
	{reach: "", on: true, floor: &no, action: actAdd},
	{reach: "", on: false, floor: &no, action: actNone},
	{reach: "", on: true, floor: &yes, action: actNone},
	{reach: "", on: false, floor: &yes, action: actDeny},
	{reach: pc.ReachStageDefault, on: true, floor: &no, action: actAdd},
	{reach: pc.ReachStageDefault, on: false, floor: &no, action: actNone},
	{reach: pc.ReachStageDefault, on: true, floor: &yes, action: actNone},
	{reach: pc.ReachStageDefault, on: false, floor: &yes, action: actDeny},
}

func toggleRuleFor(reach pc.Reach, on, floor bool) (toggleRule, bool) {
	for _, r := range toggleRules {
		if r.reach == reach && r.on == on && (r.floor == nil || *r.floor == floor) {
			return r, true
		}
	}
	return toggleRule{}, false
}

// Toggled is the result of Toggle.
type Toggled struct {
	// Value is the components input value to write; nil means remove the
	// row.
	Value json.RawMessage
	// Changed is false when the org is already in the wanted state (nothing
	// to write).
	Changed bool
}

// Toggle returns the components input for component that turns it on or off
// for org, from the stored input value (nil: no row), under the default
// Options (no except reach). It refuses a component outside the per-org
// table, an org that is not a canonical org id, and a stored row it cannot
// read.
func Toggle(component string, current []byte, org string, on bool) (Toggled, error) {
	return ToggleWith(component, current, org, on, Options{})
}

// ToggleWith is Toggle under opts: a change whose written value carries a
// reach opts refuses (an except list while Options.ExceptReach is off, so
// switching a default-on component off for one org) is refused with
// ErrToggle, saying why. The one exception is turning an org back on in an
// except list already stored (shrinksExcept): it only removes a denial, so
// staff can clear a stored except row one org at a time while the switch is
// off (the issuer holds until the row is gone; storedExceptReason).
func ToggleWith(component string, current []byte, org string, on bool, opts Options) (Toggled, error) {
	t, err := toggle(component, current, org, on)
	if err != nil || !t.Changed || t.Value == nil {
		return t, err
	}
	var v reachValue
	if derr := decodeStrict(t.Value, &v); derr == nil && opts.exceptRefused(v.Reach) && !shrinksExcept(current, v) {
		return Toggled{}, fmt.Errorf("%w: %s", ErrToggle, exceptOff)
	}
	return t, nil
}

func toggle(component string, current []byte, org string, on bool) (Toggled, error) {
	if !IsOrgComponent(component) {
		return Toggled{}, fmt.Errorf("%w: %s is not a per-org component", ErrToggle, component)
	}
	if !canonicalOrgID(org) {
		return Toggled{}, fmt.Errorf("%w: %q is not an org id", ErrToggle, org)
	}
	var v reachValue
	if current != nil {
		if err := decodeStrict(current, &v); err != nil {
			return Toggled{}, fmt.Errorf("%w: the stored input does not decode (%w); fix it on the Availability page", ErrToggle, err)
		}
	}
	floor := onFloor(component)
	rule, ok := toggleRuleFor(v.Reach, on, floor)
	if !ok {
		return Toggled{}, fmt.Errorf("%w: unknown reach %q", ErrToggle, v.Reach)
	}
	if floor && rule.action == actAdd {
		// The table never pairs the two; this is the backstop (L-453).
		return Toggled{}, fmt.Errorf("%w: %s is on for every org and takes only a deny list, never a named allow list", ErrToggle, component)
	}
	listed := map[pc.Reach][]string{}
	if v.Reach == pc.ReachNamed || v.Reach == pc.ReachExcept {
		listed[v.Reach] = append([]string(nil), v.Orgs...)
	}
	named, denied := listed[pc.ReachNamed], listed[pc.ReachExcept]
	switch rule.action {
	case actAdd:
		if slices.Contains(named, org) {
			return Toggled{Value: current, Changed: false}, nil
		}
		return listValue(component, pc.ReachNamed, append(named, org))
	case actRemove:
		if !slices.Contains(named, org) {
			return Toggled{Value: current, Changed: false}, nil
		}
		rest := slices.DeleteFunc(named, func(o string) bool { return o == org })
		if len(rest) > 0 {
			return listValue(component, pc.ReachNamed, rest)
		}
		return Toggled{Value: nil, Changed: true}, nil
	case actDeny:
		if slices.Contains(denied, org) {
			return Toggled{Value: current, Changed: false}, nil
		}
		return listValue(component, pc.ReachExcept, append(denied, org))
	case actUndeny:
		if !slices.Contains(denied, org) {
			return Toggled{Value: current, Changed: false}, nil
		}
		rest := slices.DeleteFunc(denied, func(o string) bool { return o == org })
		if len(rest) == 0 {
			return Toggled{Value: nil, Changed: true}, nil
		}
		return listValue(component, pc.ReachExcept, rest)
	case actNone:
		return Toggled{Value: current, Changed: false}, nil
	default:
		return Toggled{}, fmt.Errorf("%w: %s", ErrToggle, rule.why)
	}
}

// listValue is the named or except reach value for orgs (sorted), checked as
// an input.
func listValue(component string, reach pc.Reach, orgs []string) (Toggled, error) {
	return checkedValue(component, reachValue{Reach: reach, Orgs: sortedCopy(orgs)})
}

func checkedValue(component string, v reachValue) (Toggled, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return Toggled{}, fmt.Errorf("availcompose.Toggle: %w", err)
	}
	if err := ValidateInput(SectionComponents, component, raw); err != nil {
		return Toggled{}, err
	}
	return Toggled{Value: raw, Changed: true}, nil
}

// InputOffered reports whether the stored components input for component
// (nil: no row) offers it to org, on its own (other inputs do not change a
// component's reach). A value that does not compose offers nothing.
func InputOffered(component string, current []byte, org string) bool {
	if current == nil {
		return Offered(&pc.AvailabilityBody{IssuedAt: rowCheckTime}, component, org)
	}
	b, err := checkRow(Input{Section: SectionComponents, Key: component, Value: current, Reason: "check", Author: "staff:check"})
	if err != nil {
		return false
	}
	return Offered(&b, component, org)
}
