package telemetrygate

import "strings"

// Facts are the inputs Decide reads: the local facts, plus what the
// telemetry server last answered, which the running daemon remembers. The
// caller gathers them; nothing here touches the environment, the disk or the
// network.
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

	// Server is what the telemetry server last answered this daemon (the
	// zero value: not asked). Only the running daemon knows it; every other
	// process leaves it zero and decides on the local facts alone.
	Server ServerFacts
}

// ServerFacts are the telemetry server's last answers. A server answer only
// ever lowers or pauses what the local facts allow; it never turns telemetry
// on and never raises the tier (TEL-4).
type ServerFacts struct {
	// Checked: the daemon asked the server for its consent ceiling and got
	// an answer, Ceiling (max_tier: "off" while the server's kill switch is
	// engaged). An unreadable answer leaves the previous one in force.
	Checked bool
	Ceiling string
	// Stopped: the server's last answer told this install to stop (403,
	// 410). It lasts until the consent or the config changes or the daemon
	// restarts.
	Stopped bool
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
	RuleStoppedByServer   Rule = "stopped_by_server"
	RulePausedByServer    Rule = "paused_by_server"
	RuleOnByConsent       Rule = "on_by_consent"
	RuleOnByDefault       Rule = "on_by_default"
)

// Decision is what Decide answers.
type Decision struct {
	// On: telemetry may collect, stage and send at Tier.
	On bool
	// Tier is the tier in force: the configured tier when On (lowered to
	// what the server's ceiling admits, once the server answered), else
	// "off".
	Tier string
	// Rule is the row that decided.
	Rule Rule
	// Limited: On, but the server's ceiling lowers the configured tier.
	Limited bool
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
	// No batch before the notice of this version was shown and recorded,
	// whatever the consent state (v1.49.2 review R2-M1, operator ruling): a
	// consent recorded under an older notice (1.49.1 wrote notice 3 with it)
	// does not stand for the current one. The consent act of this version
	// records the current notice itself, so it never waits here.
	{rule: RuleNoticePending, when: func(f Facts) bool { return !f.NoticeRecorded }},
	// The server's answers come after every local row: they say why a
	// machine whose own settings allow telemetry is not sending now. A stop
	// answer lasts until the person changes something or a restart; a
	// ceiling of off (the server paused ingest) lasts until the server
	// answers with a higher one, which the daemon asks for every cycle.
	{rule: RuleStoppedByServer, when: func(f Facts) bool { return f.Server.Stopped }},
	{rule: RulePausedByServer, when: func(f Facts) bool { return f.Server.Checked && Clamp(f.Tier, f.Server.Ceiling) == off }},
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
			if f.Server.Checked {
				clamped := Clamp(d.Tier, f.Server.Ceiling)
				d.Limited = clamped != d.Tier
				d.Tier = clamped
			}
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

// Text is the rule in plain words, for `observer telemetry show`, `observer
// privacy`, the dashboard and logs. dashboard says whether a node dashboard
// serves the person who reads it: then the text names the dashboard's place
// beside the CLI step, as it always did; else it names the CLI step alone,
// so no text sends anyone to a page this build or this daemon does not have
// (headless plan phase 1). The package cannot see the build or the daemon's
// mode, so the caller says.
func (r Rule) Text(dashboard bool) string {
	w := ruleText[r]
	if !dashboard && w.cli != "" {
		return w.cli
	}
	return w.text
}

// ruleWords are a rule's words: text, and cli for a reader no dashboard
// serves ("" when text names no dashboard place).
type ruleWords struct {
	text string
	cli  string
}

var ruleText = map[Rule]ruleWords{
	RuleKillSwitch:   {text: "off: the OBSERVER_TELEMETRY kill switch is set"},
	RuleLoopDisabled: {text: "off: [telemetry] enabled = false"},
	RuleTierOff:      {text: "off: the consent tier is off"},
	RuleAboveDefault: {
		text: "off: the deep and enrichment tiers run only on your recorded consent (observer telemetry consent deep or enrichment, or the switch in Settings, Account)",
		cli:  "off: the deep and enrichment tiers run only on your recorded consent (observer telemetry consent deep or enrichment)",
	},
	RuleSignedInNoConsent: {
		text: "off: this machine is signed in to SuperBased Cloud, so usage telemetry waits for your consent (observer telemetry consent baseline, or the switch in Settings, Account)",
		cli:  "off: this machine is signed in to SuperBased Cloud, so usage telemetry waits for your consent (observer telemetry consent baseline)",
	},
	RuleSignInUnknown: {
		text: "off: the SuperBased Cloud sign-in on this machine could not be read, so usage telemetry waits for your consent (observer telemetry consent baseline, or the switch in Settings, Account)",
		cli:  "off: the SuperBased Cloud sign-in on this machine could not be read, so usage telemetry waits for your consent (observer telemetry consent baseline)",
	},
	RuleNoticePending: {
		text: "waiting: nothing is collected or sent until this version's notice has been shown to you, even if you turned telemetry on before (start the daemon in a terminal, open the dashboard, or run observer telemetry consent with the tier you want; observer telemetry consent off turns it off)",
		cli:  "waiting: nothing is collected or sent until this version's notice has been shown to you, even if you turned telemetry on before (start the daemon in a terminal, or run observer telemetry consent with the tier you want; observer telemetry consent off turns it off)",
	},
	RuleStoppedByServer: {text: "stopped: the telemetry server refused this install, so nothing is sent until you change the consent or the config, or restart Observer"},
	RulePausedByServer:  {text: "paused: the telemetry server is not accepting usage telemetry right now, so nothing is collected or sent; Observer asks again every cycle and resumes on its own"},
	RuleOnByConsent:     {text: "on: you turned it on"},
	RuleOnByDefault:     {text: "on by default (not signed in to SuperBased Cloud); turn it off with observer telemetry consent off"},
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
