package zenpass

// PassFacts are what decide whether this node serves the keyless
// pass-through, resolved by the caller (the daemon's proxy wiring and the
// `observer opencode` launcher) from its config and the organization's
// signed grant. The organization facts are already scoped to a managed
// enrolment: an individual node's grant never carries an enforce.*
// authority in force.
type PassFacts struct {
	// Switch is [proxy] zen_pass_through.
	Switch bool
	// Lane is whether the Zen agent lane is configured.
	Lane bool
	// PolicyUnread is set when the node could not read its organization's
	// grant, so it cannot tell whether one of the authorities below is in
	// force: on the launcher's one reading, and on the daemon's when its last
	// good reading had one of them in force (AfterReadError).
	PolicyUnread bool
	// EgressEnforced is a managed enrolment whose grant has enforce.egress
	// in force.
	EgressEnforced bool
	// AdmissionEnforced is a managed enrolment whose grant has
	// enforce.admission in force.
	AdmissionEnforced bool
}

// PassVerdict is the decision for PassFacts.
type PassVerdict struct {
	// On is true when the proxy may open a tunnel to a Zen host.
	On bool
	// Refused is true when the organization rules the pass-through out: a
	// keyless launch must not start, because free Zen would otherwise reach
	// OpenCode either through a tunnel the proxy cannot read or straight
	// around the proxy. It is false when only the node's own switch or lane
	// turns the pass-through off (today's behaviour: the launch starts and
	// says Zen goes direct).
	Refused bool
	// Rule names the row that decided (for tests and logs).
	Rule string
	// Reason is the plain why, for the refusal message; empty when On.
	Reason string
}

// passRule is one row of passRules.
type passRule struct {
	name    string
	match   func(PassFacts) bool
	on      bool
	refused bool
	reason  string
}

// passRules is walked top-down; the first matching row decides. The
// organization rows come before the node's own switch: on a managed node
// whose organization enforces egress or admission (operator ruling,
// v1.49.2 ZEN-3) the pass-through is off and fails closed whatever the
// switch says, and a policy the node cannot read counts as enforced.
var passRules = []passRule{
	{
		"policy_unread", func(f PassFacts) bool { return f.PolicyUnread }, false, true,
		"this machine could not read its organization's policy, so it cannot tell whether the organization enforces egress or admission",
	},
	{
		"org_egress", func(f PassFacts) bool { return f.EgressEnforced }, false, true,
		"this machine's organization enforces egress",
	},
	{
		"org_admission", func(f PassFacts) bool { return f.AdmissionEnforced }, false, true,
		"this machine's organization enforces admission",
	},
	{
		"switch_off", func(f PassFacts) bool { return !f.Switch }, false, false,
		"the Zen pass-through is off ([proxy] zen_pass_through = false)",
	},
	{
		"no_lane", func(f PassFacts) bool { return !f.Lane }, false, false,
		"the OpenCode Zen lane is not configured",
	},
	{"on", func(PassFacts) bool { return true }, true, false, ""},
}

// Pass decides whether this node serves the keyless pass-through.
func Pass(f PassFacts) PassVerdict {
	for _, r := range passRules {
		if r.match(f) {
			return PassVerdict{On: r.on, Refused: r.refused, Rule: r.name, Reason: r.reason}
		}
	}
	return PassVerdict{}
}

// readErrorRule is one row of readErrorRules.
type readErrorRule struct {
	name  string
	match func(last PassFacts, ok bool) bool
	facts func(last PassFacts) PassFacts
}

// readErrorRules is walked top-down; the first matching row decides
// (operator ruling, v1.49.2 FU-S2). Only a managed node whose organization
// enforces egress or admission fails closed on a store error; every other
// node keeps its last good reading, or the default when it has none, so a
// transient store error neither refuses a new tunnel nor closes an open one
// on a node the organization does not govern.
var readErrorRules = []readErrorRule{
	{
		"enforced_fails_closed",
		func(last PassFacts, ok bool) bool { return ok && (last.EgressEnforced || last.AdmissionEnforced) },
		func(PassFacts) PassFacts { return PassFacts{PolicyUnread: true} },
	},
	{
		"keep_last_good",
		func(_ PassFacts, ok bool) bool { return ok },
		func(last PassFacts) PassFacts {
			return PassFacts{EgressEnforced: last.EgressEnforced, AdmissionEnforced: last.AdmissionEnforced}
		},
	},
	{
		"default",
		func(PassFacts, bool) bool { return true },
		func(PassFacts) PassFacts { return PassFacts{} },
	},
}

// AfterReadError returns the organization half of PassFacts for a read of
// the node's grant that failed with a store error, given the last good
// reading (ok is false when there has been none), and the name of the rule
// that decided. The caller sets Switch and Lane as for a good reading.
func AfterReadError(last PassFacts, ok bool) (PassFacts, string) {
	for _, r := range readErrorRules {
		if r.match(last, ok) {
			return r.facts(last), r.name
		}
	}
	return PassFacts{}, ""
}
