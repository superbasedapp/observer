package pricingposture

import (
	"fmt"
	"strings"
	"time"
)

// StaleAfter is how long the source this machine checks may go without a good
// check before every surface warns (the L-495 ruling: more than three days).
const StaleAfter = 72 * time.Hour

// Kind is where this machine's prices come from right now.
type Kind string

const (
	// KindPriceList: the public price list (the vendor's signed feed).
	KindPriceList Kind = "price_list"
	// KindOrganization: the organization's signed price list.
	KindOrganization Kind = "organization"
	// KindBuiltIn: the prices compiled into this version of Observer.
	KindBuiltIn Kind = "built_in"
)

// Source is the source this machine checks for new prices.
type Source string

const (
	// SourceNone: nothing is checked (a managed machine with its
	// organization's prices turned off takes no other source).
	SourceNone Source = ""
	// SourcePriceList: the public price list.
	SourcePriceList Source = "price_list"
	// SourceOrganization: the organization's server.
	SourceOrganization Source = "organization"
)

// Check outcomes, the store's pricing_source_checks vocabulary.
const (
	CheckOK      = "ok"
	CheckFailed  = "failed"
	CheckRefused = "refused"
)

// Check is the last recorded check of one source. The zero value means never
// recorded (a fresh machine, or one upgraded from a build that kept no record).
type Check struct {
	CheckedAt time.Time
	Outcome   string
	Reason    string
	GoodAt    time.Time
}

// PriceList is the public price list this machine holds.
type PriceList struct {
	Have      bool
	Version   int64
	Models    int
	ChangedAt time.Time // when this version arrived
}

// Organization is the organization's price list this machine holds.
type Organization struct {
	// Have is true for a verified document bound to this enrolment. A stored
	// document that is not usable is Have=false with Unusable saying why.
	Have            bool
	Version         int64
	Models          int // 0 with Have: the organization signed an empty list
	ChangedAt       time.Time
	FromListVersion int64 // the price-list version its rows came from; 0 = not stated
	Unusable        string
}

// Input is every fact Describe needs, resolved by the caller at its boundary.
type Input struct {
	Now      time.Time
	Enrolled bool
	Managed  bool
	// FromOrg is the organization opt-in ([guard.budget].from_org).
	FromOrg bool
	// Authoritative: a managed machine holding enforce.budget, where the
	// organization's own prices win over the developer's.
	Authoritative bool
	// PriceListApplies is orgpricing.FeedApplies for this machine.
	PriceListApplies bool
	// AutoCheck: [pricing.feed] enabled and auto, so the daemon checks the
	// price list by itself.
	AutoCheck bool
	// CanFetch: this build can fetch the price list (false in a build without
	// the egress.pricing-feed component), so a Check now is possible.
	CanFetch bool
	// EnrolmentUnknown: the machine's enrolment could not be read, so the cost
	// engine applies neither source.
	EnrolmentUnknown  bool
	PriceList         PriceList
	Organization      Organization
	PriceListCheck    Check
	OrganizationCheck Check
}

// Posture is the one answer every surface renders.
type Posture struct {
	Kind  Kind   `json:"kind"`
	Label string `json:"label"`
	Line  string `json:"line"`
	// Summary names the prices in use without times, for a sentence such as
	// "Prices in force now: <summary>".
	Summary         string `json:"summary"`
	Note            string `json:"note,omitempty"`
	Version         int64  `json:"version,omitempty"`
	Models          int    `json:"models,omitempty"`
	FromListVersion int64  `json:"from_price_list_version,omitempty"`
	ChangedAt       string `json:"changed_at,omitempty"`
	CheckedAt       string `json:"checked_at,omitempty"`
	LastGoodAt      string `json:"last_good_at,omitempty"`
	Checks          Source `json:"checks,omitempty"`
	Stale           bool   `json:"stale"`
	Warning         string `json:"warning,omitempty"`
	NextStep        string `json:"next_step,omitempty"`
	CanCheckNow     bool   `json:"can_check_now"`
	YourPrices      string `json:"your_prices"`
}

// kindRule is one row of the source table: the first row whose when holds
// decides the kind, the source checked and the note.
type kindRule struct {
	name   string
	when   func(Input) bool
	kind   Kind
	checks Source
	note   func(Input) string
}

func noNote(Input) string { return "" }

var kindRules = []kindRule{
	{
		name:   "the enrolment cannot be read",
		when:   func(in Input) bool { return in.EnrolmentUnknown },
		kind:   KindBuiltIn,
		checks: SourceNone,
		note: func(Input) string {
			return "this machine's enrolment could not be read, so neither the public price list nor an organization's prices apply"
		},
	},
	{
		name: "the organization's list is in use",
		when: func(in Input) bool {
			return in.Enrolled && in.FromOrg && in.Organization.Have && in.Organization.Models > 0
		},
		kind:   KindOrganization,
		checks: SourceOrganization,
		note:   noNote,
	},
	{
		name:   "the organization supplies the prices but none are usable yet",
		when:   func(in Input) bool { return in.Enrolled && in.FromOrg },
		kind:   KindBuiltIn,
		checks: SourceOrganization,
		note: func(in Input) string {
			switch {
			case in.Organization.Unusable != "":
				return in.Organization.Unusable
			case in.Organization.Have:
				return fmt.Sprintf("your organization's list v%d names no models, so the built-in prices apply", in.Organization.Version)
			default:
				return "your organization has not sent prices yet"
			}
		},
	},
	{
		name:   "the public price list is held",
		when:   func(in Input) bool { return in.PriceListApplies && in.PriceList.Have },
		kind:   KindPriceList,
		checks: SourcePriceList,
		note:   noNote,
	},
	{
		name:   "the public price list is used but not fetched yet",
		when:   func(in Input) bool { return in.PriceListApplies },
		kind:   KindBuiltIn,
		checks: SourcePriceList,
		note: func(in Input) string {
			if !in.AutoCheck {
				return "the public price list has not been fetched yet, and automatic checks are off"
			}
			return "the public price list has not been fetched yet"
		},
	},
	{
		name:   "a managed machine with its organization's prices turned off",
		when:   func(Input) bool { return true },
		kind:   KindBuiltIn,
		checks: SourceNone,
		note: func(Input) string {
			return "this managed machine has its organization's prices turned off ([guard.budget].from_org), " +
				"and a managed machine takes prices only from its organization"
		},
	},
}

// warnFacts are the derived facts the warning table reads.
type warnFacts struct {
	in       Input
	checks   Source
	check    Check
	lastGood time.Time
}

// warnRule is one row of the staleness table: the first row whose when holds
// decides whether there is a warning, its text and the next step.
type warnRule struct {
	name    string
	when    func(warnFacts) bool
	warning func(warnFacts) string // nil: no warning
	next    string
	stale   bool
}

const (
	nextOrgRefused = "Ask your organization's admin to check the Observer server; `observer org status` shows this machine's enrolment."
	nextOrgFailed  = "Check this machine's network, or ask your organization's admin whether the Observer server is up. Prices stay as they are until it answers."
	nextOrgIdle    = "Start Observer (`observer start`); it checks your organization's prices each time it reports in."
	nextListRetry  = "Press Check now (or run `observer pricing sync`) to try again; if it is still refused, update Observer."
	nextListFailed = "Check this machine's network, then press Check now (or run `observer pricing sync`)."
	nextListManual = "Press Check now (or run `observer pricing sync`), or turn automatic checks back on with `auto = true` under [pricing.feed]."
	nextListIdle   = "Start Observer (`observer start`) so it checks by itself, or press Check now."
)

var warnRules = []warnRule{
	{
		name: "nothing is checked",
		when: func(f warnFacts) bool { return f.checks == SourceNone },
	},
	{
		name: "the organization refused the last check",
		when: func(f warnFacts) bool { return f.checks == SourceOrganization && f.check.Outcome == CheckRefused },
		warning: func(f warnFacts) string {
			return "The last check of your organization's prices was refused: " + f.check.Reason + "."
		},
		next: nextOrgRefused,
	},
	{
		name: "the price list refused the last check",
		when: func(f warnFacts) bool { return f.checks == SourcePriceList && f.check.Outcome == CheckRefused },
		warning: func(f warnFacts) string {
			return "The last check of the public price list was refused: " + f.check.Reason + "."
		},
		next: nextListRetry,
	},
	{
		name: "the organization has never answered",
		when: func(f warnFacts) bool {
			return f.checks == SourceOrganization && f.lastGood.IsZero() && f.check.Outcome == CheckFailed
		},
		warning: func(f warnFacts) string {
			return "Your organization's server has not answered this machine yet (last tried " + stamp(f.check.CheckedAt) + ")."
		},
		next: nextOrgFailed,
	},
	{
		name: "the price list has never answered",
		when: func(f warnFacts) bool {
			return f.checks == SourcePriceList && f.lastGood.IsZero() && f.check.Outcome == CheckFailed
		},
		warning: func(f warnFacts) string {
			return "The public price list has not answered yet (last tried " + stamp(f.check.CheckedAt) + ")."
		},
		next: nextListFailed,
	},
	{
		name: "a good check within three days, or none yet",
		when: func(f warnFacts) bool { return f.lastGood.IsZero() || f.in.Now.Sub(f.lastGood) <= StaleAfter },
	},
	{
		name: "the organization stopped answering",
		when: func(f warnFacts) bool { return f.checks == SourceOrganization && f.check.Outcome == CheckFailed },
		warning: func(f warnFacts) string {
			return "Your organization's server has not answered since " + stamp(f.lastGood) + "."
		},
		next:  nextOrgFailed,
		stale: true,
	},
	{
		name: "the organization has not been checked",
		when: func(f warnFacts) bool { return f.checks == SourceOrganization },
		warning: func(f warnFacts) string {
			return "This machine has not checked your organization's prices since " + stamp(f.lastGood) + "."
		},
		next:  nextOrgIdle,
		stale: true,
	},
	{
		name: "the price list stopped answering",
		when: func(f warnFacts) bool { return f.check.Outcome == CheckFailed },
		warning: func(f warnFacts) string {
			return "The public price list has not answered since " + stamp(f.lastGood) + "."
		},
		next:  nextListFailed,
		stale: true,
	},
	{
		name: "the price list is checked only by hand",
		when: func(f warnFacts) bool { return !f.in.AutoCheck },
		warning: func(f warnFacts) string {
			return "The public price list has not been checked since " + stamp(f.lastGood) + "; automatic checks are off on this machine."
		},
		next:  nextListManual,
		stale: true,
	},
	{
		name: "the price list has not been checked",
		when: func(warnFacts) bool { return true },
		warning: func(f warnFacts) string {
			return "The public price list has not been checked since " + stamp(f.lastGood) + "."
		},
		next:  nextListIdle,
		stale: true,
	},
}

// Describe returns the posture for in: the first matching row of kindRules,
// then the first matching row of warnRules.
func Describe(in Input) Posture {
	var kr kindRule
	for _, r := range kindRules {
		if r.when(in) {
			kr = r
			break
		}
	}
	out := Posture{
		Kind:        kr.kind,
		Label:       labels[kr.kind],
		Note:        kr.note(in),
		Checks:      kr.checks,
		CanCheckNow: kr.checks == SourcePriceList && in.CanFetch,
		YourPrices:  yourPrices(in),
	}

	var check Check
	var changed time.Time
	switch kr.checks {
	case SourcePriceList:
		check, changed = in.PriceListCheck, in.PriceList.ChangedAt
	case SourceOrganization:
		check, changed = in.OrganizationCheck, in.Organization.ChangedAt
	}
	switch out.Kind {
	case KindPriceList:
		out.Version, out.Models = in.PriceList.Version, in.PriceList.Models
	case KindOrganization:
		out.Version, out.Models = in.Organization.Version, in.Organization.Models
		out.FromListVersion = in.Organization.FromListVersion
	}
	// A version's arrival was itself a good check, so a machine upgraded from a
	// build that kept no check record still has an honest last-good time.
	lastGood := later(check.GoodAt, changed)
	checked := later(check.CheckedAt, changed)
	out.ChangedAt = rfc(changed)
	out.CheckedAt = rfc(checked)
	out.LastGoodAt = rfc(lastGood)

	f := warnFacts{in: in, checks: kr.checks, check: check, lastGood: lastGood}
	for _, r := range warnRules {
		if !r.when(f) {
			continue
		}
		if r.warning != nil {
			out.Warning = r.warning(f)
			out.NextStep = r.next
			out.Stale = r.stale
		}
		break
	}
	out.Line = line(out, changed, checked)
	out.Summary = summary(out)
	return out
}

// summary names the prices in use without times.
func summary(p Posture) string {
	switch p.Kind {
	case KindPriceList:
		return fmt.Sprintf("the public price list v%d (%s)", p.Version, models(p.Models))
	case KindOrganization:
		s := fmt.Sprintf("your organization's list v%d (%s)", p.Version, models(p.Models))
		if p.FromListVersion > 0 {
			s += fmt.Sprintf(", from price list v%d", p.FromListVersion)
		}
		return s
	default:
		return "the prices built into this version of Observer"
	}
}

var labels = map[Kind]string{
	KindPriceList:    "Public price list",
	KindOrganization: "Your organization",
	KindBuiltIn:      "Built into this version",
}

// line renders the one-line answer.
func line(p Posture, changed, checked time.Time) string {
	var b strings.Builder
	switch p.Kind {
	case KindPriceList:
		fmt.Fprintf(&b, "Public price list v%d (%s)", p.Version, models(p.Models))
	case KindOrganization:
		fmt.Fprintf(&b, "Your organization's list v%d (%s)", p.Version, models(p.Models))
		if p.FromListVersion > 0 {
			fmt.Fprintf(&b, ", from price list v%d", p.FromListVersion)
		}
	default:
		b.WriteString("Built into this version of Observer")
		if p.Note != "" {
			b.WriteString(" (" + p.Note + ")")
		}
	}
	if p.Kind != KindBuiltIn && !changed.IsZero() {
		b.WriteString(", updated " + day(changed))
	}
	if p.Checks != SourceNone {
		if checked.IsZero() {
			b.WriteString(", not checked yet")
		} else {
			b.WriteString(", last checked " + stamp(checked))
		}
	}
	return b.String()
}

// yourPrices is the one sentence about the developer's own prices.
func yourPrices(in Input) string {
	switch {
	case in.Authoritative:
		return "Your own prices win over the price list; on this managed machine your organization's own prices win over yours."
	case in.Enrolled && in.FromOrg:
		return "Your own prices always win over your organization's prices and over the price list."
	default:
		return "Your own prices always win over the price list and the built-in prices."
	}
}

func models(n int) string {
	if n == 1 {
		return "1 model"
	}
	return fmt.Sprintf("%d models", n)
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func day(t time.Time) string   { return t.UTC().Format("2006-01-02") }
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
