package pricingposture

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) time.Time { return now.Add(-d) }

func good(at time.Time) Check { return Check{CheckedAt: at, Outcome: CheckOK, GoodAt: at} }

// One case per kindRules row, top-down.
func TestDescribeKind(t *testing.T) {
	org := Organization{Have: true, Version: 4, Models: 168, ChangedAt: ago(time.Hour), FromListVersion: 15}
	list := PriceList{Have: true, Version: 15, Models: 379, ChangedAt: ago(2 * time.Hour)}
	cases := []struct {
		name     string
		in       Input
		kind     Kind
		checks   Source
		line     string
		noteHas  string
		checkNow bool
	}{
		{
			name:    "the enrolment cannot be read",
			in:      Input{Now: now, EnrolmentUnknown: true, PriceListApplies: true, CanFetch: true},
			kind:    KindBuiltIn,
			checks:  SourceNone,
			noteHas: "could not be read",
		},
		{
			name:   "the organization's list is in use",
			in:     Input{Now: now, Enrolled: true, FromOrg: true, Organization: org, OrganizationCheck: good(ago(time.Minute))},
			kind:   KindOrganization,
			checks: SourceOrganization,
			line:   "Your organization's list v4 (168 models), from price list v15, updated 2026-12-15, last checked 2026-12-15 11:59 UTC",
		},
		{
			name:    "the organization supplies the prices but none are usable yet",
			in:      Input{Now: now, Enrolled: true, FromOrg: true},
			kind:    KindBuiltIn,
			checks:  SourceOrganization,
			noteHas: "has not sent prices yet",
		},
		{
			name:     "the public price list is held",
			in:       Input{Now: now, PriceListApplies: true, AutoCheck: true, CanFetch: true, PriceList: list, PriceListCheck: good(ago(time.Minute))},
			kind:     KindPriceList,
			checks:   SourcePriceList,
			line:     "Public price list v15 (379 models), updated 2026-12-15, last checked 2026-12-15 11:59 UTC",
			checkNow: true,
		},
		{
			name:     "the public price list is used but not fetched yet",
			in:       Input{Now: now, PriceListApplies: true, CanFetch: true},
			kind:     KindBuiltIn,
			checks:   SourcePriceList,
			noteHas:  "automatic checks are off",
			checkNow: true,
		},
		{
			name:    "a managed machine with its organization's prices turned off",
			in:      Input{Now: now, Enrolled: true, Managed: true},
			kind:    KindBuiltIn,
			checks:  SourceNone,
			noteHas: "turned off",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Describe(c.in)
			if p.Kind != c.kind || p.Checks != c.checks || p.CanCheckNow != c.checkNow {
				t.Fatalf("got kind=%s checks=%q checkNow=%v, want %s %q %v", p.Kind, p.Checks, p.CanCheckNow, c.kind, c.checks, c.checkNow)
			}
			if p.Summary == "" || strings.Contains(p.Summary, "checked") {
				t.Fatalf("summary = %q, want the prices named without times", p.Summary)
			}
			if c.line != "" && p.Line != c.line {
				t.Fatalf("line = %q\nwant  %q", p.Line, c.line)
			}
			if c.noteHas != "" && !strings.Contains(p.Note, c.noteHas) {
				t.Fatalf("note = %q, want it to say %q", p.Note, c.noteHas)
			}
			for _, word := range []string{"feed", "baked", "cost engine", "—"} {
				if strings.Contains(strings.ToLower(p.Line+p.Note), word) {
					t.Fatalf("user-facing text says %q: %q / %q", word, p.Line, p.Note)
				}
			}
		})
	}
}

// One case per warnRules row, top-down.
func TestDescribeWarning(t *testing.T) {
	org := Organization{Have: true, Version: 4, Models: 10, ChangedAt: ago(10 * 24 * time.Hour)}
	list := PriceList{Have: true, Version: 15, Models: 10, ChangedAt: ago(10 * 24 * time.Hour)}
	orgIn := func(c Check) Input {
		return Input{Now: now, Enrolled: true, FromOrg: true, Organization: org, OrganizationCheck: c}
	}
	listIn := func(auto bool, c Check) Input {
		return Input{Now: now, PriceListApplies: true, AutoCheck: auto, PriceList: list, PriceListCheck: c}
	}
	failedSince := func(goodAt time.Time) Check {
		return Check{CheckedAt: ago(time.Minute), Outcome: CheckFailed, Reason: "did not answer", GoodAt: goodAt}
	}
	cases := []struct {
		name  string
		in    Input
		warn  string // "" = no warning
		next  string
		stale bool
	}{
		{name: "nothing is checked", in: Input{Now: now, Enrolled: true, Managed: true}},
		{
			name: "the organization refused the last check",
			in:   orgIn(Check{CheckedAt: ago(time.Minute), Outcome: CheckRefused, Reason: "your organization's server is too old to send prices", GoodAt: ago(time.Hour)}),
			warn: "refused: your organization's server is too old to send prices",
			next: nextOrgRefused,
		},
		{
			name: "the price list refused the last check",
			in:   listIn(true, Check{CheckedAt: ago(time.Minute), Outcome: CheckRefused, Reason: "could not be verified"}),
			warn: "public price list was refused",
			next: nextListRetry,
		},
		{
			name: "the organization has never answered",
			in:   Input{Now: now, Enrolled: true, FromOrg: true, OrganizationCheck: failedSince(time.Time{})},
			warn: "has not answered this machine yet",
			next: nextOrgFailed,
		},
		{
			name: "the price list has never answered",
			in:   Input{Now: now, PriceListApplies: true, AutoCheck: true, PriceListCheck: failedSince(time.Time{})},
			warn: "has not answered yet",
			next: nextListFailed,
		},
		{name: "a good check within three days", in: orgIn(good(ago(71 * time.Hour)))},
		{name: "no check yet and nothing held", in: Input{Now: now, PriceListApplies: true, AutoCheck: true}},
		{
			name:  "the organization stopped answering",
			in:    orgIn(failedSince(ago(4 * 24 * time.Hour))),
			warn:  "Your organization's server has not answered since 2026-12-11 12:00 UTC.",
			next:  nextOrgFailed,
			stale: true,
		},
		{
			name:  "the organization has not been checked",
			in:    orgIn(good(ago(5 * 24 * time.Hour))),
			warn:  "has not checked your organization's prices since 2026-12-10",
			next:  nextOrgIdle,
			stale: true,
		},
		{
			name:  "the price list stopped answering",
			in:    listIn(true, failedSince(ago(4*24*time.Hour))),
			warn:  "The public price list has not answered since 2026-12-11 12:00 UTC.",
			next:  nextListFailed,
			stale: true,
		},
		{
			name:  "the price list is checked only by hand",
			in:    listIn(false, good(ago(4*24*time.Hour))),
			warn:  "automatic checks are off",
			next:  nextListManual,
			stale: true,
		},
		{
			name:  "the price list has not been checked",
			in:    listIn(true, Check{}), // upgraded machine: no record, list arrived 10 days ago
			warn:  "has not been checked since 2026-12-05",
			next:  nextListIdle,
			stale: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Describe(c.in)
			if c.warn == "" {
				if p.Warning != "" || p.Stale {
					t.Fatalf("unexpected warning %q (stale=%v)", p.Warning, p.Stale)
				}
				return
			}
			if !strings.Contains(p.Warning, c.warn) || p.NextStep != c.next || p.Stale != c.stale {
				t.Fatalf("warning=%q next=%q stale=%v\nwant warning containing %q next=%q stale=%v",
					p.Warning, p.NextStep, p.Stale, c.warn, c.next, c.stale)
			}
		})
	}
}

// The your-own-prices sentence follows who wins on this machine.
func TestYourPrices(t *testing.T) {
	if s := Describe(Input{Now: now, Enrolled: true, Managed: true, FromOrg: true, Authoritative: true}).YourPrices; !strings.Contains(s, "organization's own prices win over yours") {
		t.Fatalf("authoritative: %q", s)
	}
	if s := Describe(Input{Now: now, Enrolled: true, FromOrg: true}).YourPrices; !strings.Contains(s, "always win over your organization's prices") {
		t.Fatalf("individual enrolled: %q", s)
	}
	if s := Describe(Input{Now: now, PriceListApplies: true}).YourPrices; !strings.Contains(s, "always win over the price list") {
		t.Fatalf("standalone: %q", s)
	}
}

// A build that cannot fetch the price list offers no Check now.
func TestCheckNowNeedsAFetchingBuild(t *testing.T) {
	if Describe(Input{Now: now, PriceListApplies: true}).CanCheckNow {
		t.Fatal("Check now offered in a build that cannot fetch the price list")
	}
}
