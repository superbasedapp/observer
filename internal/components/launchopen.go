package components

import "sort"

// launchOpen is the explicit list of components a pooled host runs at launch
// IN ADDITION to the compiled defaults, when no availability envelope has
// ever been verified (plan 06 18.3.3 "The pooled launch floor"). It is
// reviewed in code. It is not "stable only": that would switch off the
// vendor pollers and the Plane A OTLP gateway, which the Business plan sells
// (plan 06 8.3). Every id here must be offerable in pooled (ReachPooledOffer);
// the floor can never open what a row's Reach does not allow.
var launchOpen = []string{
	"org.planea.gateway",
	"org.pollers.cc",
	"org.pollers.codex",
	"org.pollers.copilot",
	"org.pollers.cortex",
	"org.pollers.cursor",
	"org.pollers.kimchi",
	"org.pollers.m365",
	// Wave 17 lane pooled-integrations: the Integrations and vendor-exports
	// admin pages, on the request seam; staff close them with the deny list
	// or the envelope.
	"org.vendorconn",
	// Lane AIGW-A (operator, 2026-11-29): the hosted AI gateway is on for
	// every pooled org by default, still gated by the plan's org.aigateway
	// capability (layer 3), the inference control for route aigateway and
	// the usage gate (internal/orgserver/aigwpooled). Staff switch it off
	// for one org with an except reach (the per-org deny list), the whole
	// platform with an off reach, or one host with the deny list.
	"org.aigateway",
}

// defaultOnForAll lists the launch-open ids that are on for EVERY pooled org
// and are never narrowed to a named allow list (L-453, operator 2026-12-03:
// "AI gateway should be default ON for all, not named alone"). For these an
// envelope's named reach reads floor OR listed, which is the floor, so the
// only per-org control is the except reach (a deny list) and the only
// platform one is off. Floor-or-listed, not a refusal at verification: a
// host that refused an envelope carrying the pre-roll beta named row would
// keep the older envelope in force and freeze every later availability
// change (the hazard a new reach has, HGW-26), while floor-or-listed is
// accepted by every build and never offers more than the floor already
// does. Every id here must be in launchOpen (TestDefaultOnForAllIsLaunchOpen).
var defaultOnForAll = []string{"org.aigateway"}

// DefaultOnForAll reports whether id is on for every pooled org and takes
// only a deny list per org, never a named allow list.
func DefaultOnForAll(id string) bool {
	for _, x := range defaultOnForAll {
		if x == id {
			return true
		}
	}
	return false
}

// LaunchOpen returns the launch-open ids, sorted.
func LaunchOpen() []string {
	out := append([]string(nil), launchOpen...)
	sort.Strings(out)
	return out
}

// PooledFloor returns the ids of rows a pooled host runs with no verified
// envelope: every row whose Reach is on in pooled, plus the launch-open list
// (restricted to rows that are offerable in pooled), sorted. Core is
// included; the resolver never blocks it.
func PooledFloor(rows []Component) []string {
	open := toSet(launchOpen)
	var out []string
	for _, c := range rows {
		if c.Class == ClassCore || c.Reach.Has(ReachPooled) || (open[c.ID] && c.Reach.Has(ReachPooledOffer)) {
			out = append(out, c.ID)
		}
	}
	sort.Strings(out)
	return out
}
