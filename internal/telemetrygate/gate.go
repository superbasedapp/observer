package telemetrygate

import "strings"

// Facts are the local inputs Decide reads. The caller gathers them; nothing
// here touches the environment, the disk or the network.
type Facts struct {
	// KillSwitch: OBSERVER_TELEMETRY is set to anything but "" or "on".
	KillSwitch bool
	// Enabled is [telemetry] enabled (the sending loop's switch).
	Enabled bool
	// Tier is the configured tier ([telemetry] tier, normalized by the
	// config: "off", "baseline", "enrichment", "error", "usage" or "deep").
	Tier string
	// ConsentTier is the tier of the consent the person last recorded
	// (`observer telemetry consent <tier>` or the dashboard switch); "" when
	// none was ever recorded.
	ConsentTier string
	// SignedIn: this machine holds a SuperBased Cloud sign-in (signed in, or
	// a stored sign-in that has expired: the device is tied to the account
	// either way).
	SignedIn bool
	// SignInUnknown: the SuperBased Cloud sign-in could not be read (the
	// credential store did not open). It is read as a sign-in would be: the
	// machine never runs on the default, it waits for a recorded consent
	// (fork-merge round 2, L2: an error fails closed, never toward sending).
	SignInUnknown bool
	// NoticeRecorded: the one-time notice was shown to the person (a
	// terminal, the dashboard or VS Code) and recorded as shown.
	NoticeRecorded bool
}

// Rule names the row that decided.
type Rule string

// The rules, in table order.
const (
	RuleKillSwitch        Rule = "kill_switch"
	RuleLoopDisabled      Rule = "loop_disabled"
	RuleTierOff           Rule = "tier_off"
	RuleSignedInNoConsent Rule = "signed_in_needs_consent"
	RuleSignInUnknown     Rule = "sign_in_unknown"
	RuleAboveDefault      Rule = "tier_needs_consent"
	RuleNoticePending     Rule = "notice_pending"
	RuleOnByConsent       Rule = "on_by_consent"
	RuleOnByDefault       Rule = "on_by_default"
)

// Decision is what Decide answers.
type Decision struct {
	// On: telemetry may collect, stage and send at Tier.
	On bool
	// Tier is the tier in force: the configured tier when On, else "off".
	Tier string
	// Rule is the row that decided.
	Rule Rule
}

// Consented reports whether the person recorded a consent for the tier in
// force (as opposed to running on the default).
func (f Facts) Consented() bool {
	tier := normalize(f.Tier)
	return tier != off && normalize(f.ConsentTier) == tier
}

// row is one rule of the table: when it matches, the decision is On or off.
type row struct {
	rule Rule
	when func(Facts) bool
	on   bool
}

// rows is the decision table, walked top-down; the first match decides.
var rows = []row{
	{rule: RuleKillSwitch, when: func(f Facts) bool { return f.KillSwitch }},
	{rule: RuleLoopDisabled, when: func(f Facts) bool { return !f.Enabled }},
	{rule: RuleTierOff, when: func(f Facts) bool { return normalize(f.Tier) == off }},
	// Never on by default for a machine signed in to SuperBased Cloud: it
	// waits for a recorded consent, as Cloud Intelligence does.
	{rule: RuleSignedInNoConsent, when: func(f Facts) bool { return f.SignedIn && !f.Consented() }},
	// A sign-in that could not be read is never read as signed out: the
	// default waits for a recorded consent, as it does signed in.
	{rule: RuleSignInUnknown, when: func(f Facts) bool { return f.SignInUnknown && !f.Consented() }},
	// The default is the content-free baseline (or the narrower error
	// tier): deep and enrichment run only on the person's recorded consent
	// for that tier (TEL-4), never because the config file says so.
	{rule: RuleAboveDefault, when: func(f Facts) bool { return aboveDefault[normalize(f.Tier)] && !f.Consented() }},
	// No batch before the notice was shown and recorded. A recorded consent
	// counts as shown: the consent act shows the disclosure first.
	{rule: RuleNoticePending, when: func(f Facts) bool { return !f.NoticeRecorded && !f.Consented() }},
	{rule: RuleOnByConsent, when: Facts.Consented, on: true},
	{rule: RuleOnByDefault, when: func(Facts) bool { return true }, on: true},
}

// Decide walks the table and returns the first matching row's decision.
func Decide(f Facts) Decision {
	for _, r := range rows {
		if !r.when(f) {
			continue
		}
		d := Decision{On: r.on, Tier: off, Rule: r.rule}
		if r.on {
			d.Tier = normalize(f.Tier)
		}
		return d
	}
	return Decision{Tier: off}
}

// NeedsSignIn reports whether the sign-in fact can still change the answer
// once the other facts are known: the caller uses it to skip reading the
// credential store when earlier rows already decided, or when a recorded
// consent makes sign-in irrelevant.
func NeedsSignIn(f Facts) bool {
	return !f.KillSwitch && f.Enabled && normalize(f.Tier) != off && !f.Consented()
}

// Text is the rule in plain words, for `observer telemetry show`, the
// dashboard and logs.
func (r Rule) Text() string { return ruleText[r] }

var ruleText = map[Rule]string{
	RuleKillSwitch:        "off: the OBSERVER_TELEMETRY kill switch is set",
	RuleLoopDisabled:      "off: [telemetry] enabled = false",
	RuleTierOff:           "off: the consent tier is off",
	RuleAboveDefault:      "off: the deep and enrichment tiers run only on your recorded consent (observer telemetry consent deep or enrichment, or the switch in Settings, Account)",
	RuleSignedInNoConsent: "off: this machine is signed in to SuperBased Cloud, so usage telemetry waits for your consent (observer telemetry consent baseline, or the switch in Settings, Account)",
	RuleSignInUnknown:     "off: the SuperBased Cloud sign-in on this machine could not be read, so usage telemetry waits for your consent (observer telemetry consent baseline, or the switch in Settings, Account)",
	RuleNoticePending:     "waiting: nothing is collected or sent until the notice has been shown to you (start the daemon in a terminal, open the dashboard, or run observer telemetry consent baseline or off)",
	RuleOnByConsent:       "on: you turned it on",
	RuleOnByDefault:       "on by default (not signed in to SuperBased Cloud); turn it off with observer telemetry consent off",
}

const off = "off"

// aboveDefault are the tiers that carry more than the content-free default.
var aboveDefault = map[string]bool{"deep": true, "enrichment": true}

// admits says which tiers a tier covers: the tiers whose events it also
// allows. deep and enrichment are separate branches above baseline, not
// one ladder, so neither admits the other.
var admits = map[string]map[string]bool{
	off:          {off: true},
	"error":      {off: true, "error": true},
	"baseline":   {off: true, "error": true, "baseline": true},
	"deep":       {off: true, "error": true, "baseline": true, "deep": true},
	"enrichment": {off: true, "error": true, "baseline": true, "enrichment": true},
}

// Admits reports whether tier have allows every event tier want emits: a
// move from have to want needs no purge exactly when want admits have.
func Admits(have, want string) bool { return admits[normalize(have)][normalize(want)] }

// AboveDefault reports whether tier carries more than the content-free
// default (deep, enrichment), so it runs only on a recorded consent.
func AboveDefault(tier string) bool { return aboveDefault[normalize(tier)] }

// clampOrder is the order Clamp tries tiers in after the local one.
var clampOrder = []string{"baseline", "error", off}

// Clamp is the tier to run at under a server's consent ceiling (max_tier):
// the local tier when the ceiling admits it, else the widest of baseline,
// error and off that both the local tier and the ceiling admit. It never
// raises the local tier and never adopts the ceiling: a ceiling of deep
// never makes an enrichment client deep (TEL-4). An unknown or empty
// ceiling reads off, so it fails closed. The answer is normalized (legacy
// "usage" reads baseline).
func Clamp(local, ceiling string) string {
	l, c := normalize(local), normalize(ceiling)
	for _, t := range append([]string{l}, clampOrder...) {
		if admits[l][t] && admits[c][t] {
			return t
		}
	}
	return off
}

// normalize maps the legacy "usage" label to baseline and anything unknown
// or empty to off, the same reading the contract applies.
func normalize(tier string) string {
	switch t := strings.ToLower(strings.TrimSpace(tier)); t {
	case "usage":
		return "baseline"
	case "baseline", "enrichment", "error", "deep":
		return t
	default:
		return off
	}
}
