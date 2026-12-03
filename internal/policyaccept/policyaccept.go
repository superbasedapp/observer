package policyaccept

// NodeClass is what kind of enrolment a node holds, for the policy-family
// decision. It is resolved once per decision by Classify.
type NodeClass string

// NodeClass values.
const (
	// ClassUnenrolled is a node with no organization enrolment.
	ClassUnenrolled NodeClass = "unenrolled"
	// ClassIndividual is a node enrolled under individual tenancy: its
	// accept lists are its operator's own opt-in, never changed for it.
	ClassIndividual NodeClass = "individual"
	// ClassManagedNoConsent is a managed enrolment without an accepted,
	// unexpired managed-consent grant: nothing was consented to, so nothing
	// is accepted on its behalf and nothing is asked.
	ClassManagedNoConsent NodeClass = "managed_no_consent"
	// ClassTeam is a managed enrolment with an accepted grant in a team
	// organization: the operator is asked once.
	ClassTeam NodeClass = "team"
	// ClassOwner is a managed enrolment with an accepted grant in an
	// organization of one, as the grant's own SIGNED owner_managed statement
	// says: once the owner has been told (OwnerAcknowledged), the node
	// accepts every family the organization publishes, with enforcement for
	// the families the grant's authority governs.
	ClassOwner NodeClass = "owner"
)

// ClassFacts are the enrolment facts Classify reads, resolved at the
// boundary (the enrolment row, its tenancy and its stored grant).
type ClassFacts struct {
	// Enrolled is true when the node holds an organization enrolment.
	Enrolled bool
	// Managed is true for managed tenancy (by enrolment, or by the
	// organization's switch to enterprise).
	Managed bool
	// ConsentedGrant is true when the enrolment holds an accepted grant
	// recorded under managed consent that has not expired.
	ConsentedGrant bool
	// SignedOwnerManaged is the organization's SIGNED statement that its
	// only admin and its only developer are the same person
	// (orgcontract.EnrolmentGrant.OwnerManaged), true only when the stored
	// grant carrying it re-verifies under the pinned org key. An older
	// server never signs it, which reads as false: such a node is a team,
	// never an owner (POLICY-OWNER-1).
	SignedOwnerManaged bool
	// OwnerStatement is the server's latest UNSIGNED statement of the same
	// fact (EnrollResponse.OwnerManaged, restated on every push as
	// PushResponse.OwnerManaged). It can only LOWER the class: false makes
	// the node a team even when its grant says owner (the organization
	// gained a member since the grant was signed); true raises nothing on
	// its own.
	OwnerStatement bool
}

// classRule is one row of classRules.
type classRule struct {
	name  string
	when  func(ClassFacts) bool
	class NodeClass
}

// classRules is walked top-down; the first row whose when holds decides.
var classRules = []classRule{
	{"not enrolled", func(f ClassFacts) bool { return !f.Enrolled }, ClassUnenrolled},
	{"individual tenancy", func(f ClassFacts) bool { return !f.Managed }, ClassIndividual},
	{"no accepted managed grant", func(f ClassFacts) bool { return !f.ConsentedGrant }, ClassManagedNoConsent},
	// Both copies must agree: the signed one raises, the unsigned one can
	// only lower.
	{"organization of one", func(f ClassFacts) bool { return f.SignedOwnerManaged && f.OwnerStatement }, ClassOwner},
	{"team organization", func(ClassFacts) bool { return true }, ClassTeam},
}

// Classify returns the node's class for the policy-family decision.
func Classify(f ClassFacts) NodeClass {
	for _, r := range classRules {
		if r.when(f) {
			return r.class
		}
	}
	return ClassUnenrolled
}

// TeamChoice is a node's one answer to "accept the policy families your
// organization publishes, with enforcement?", recorded for its enrolment. A
// team is asked it; an owner may give it (accept --published acknowledges
// the owner disclosure, decline --published turns automatic accepts off).
type TeamChoice string

// TeamChoice values.
const (
	// TeamUndecided: the question has not been answered (the zero value).
	TeamUndecided TeamChoice = ""
	// TeamAcceptPublished: accept every family the organization publishes,
	// with enforcement pre-authorized, unless a family was declined.
	TeamAcceptPublished TeamChoice = "accept_published"
	// TeamDeclined: accept nothing automatically; per-family decisions
	// (`observer org policy accept`) still apply. An owner node records it
	// too (`decline --published`), and it binds an owner the same way.
	TeamDeclined TeamChoice = "declined"
)

// ValidTeamChoice reports whether c is a known choice (the zero value
// included).
func ValidTeamChoice(c TeamChoice) bool {
	switch c {
	case TeamUndecided, TeamAcceptPublished, TeamDeclined:
		return true
	}
	return false
}

// Decision is what was recorded for one family under one enrolment.
type Decision string

// Decision values.
const (
	// DecisionNone: nothing recorded (the zero value).
	DecisionNone Decision = ""
	// DecisionAccepted: accepted, enforcement not pre-authorized.
	DecisionAccepted Decision = "accepted"
	// DecisionAcceptedEnforce: accepted with enforcement pre-authorized.
	DecisionAcceptedEnforce Decision = "accepted_enforce"
	// DecisionDeclined: declined; never accepted automatically again for
	// this enrolment.
	DecisionDeclined Decision = "declined"
)

// ValidDecision reports whether d is a known decision (the zero value
// included).
func ValidDecision(d Decision) bool {
	switch d {
	case DecisionNone, DecisionAccepted, DecisionAcceptedEnforce, DecisionDeclined:
		return true
	}
	return false
}

// Action is what Decide says to do for one family.
type Action string

// Action values.
const (
	// ActionNone: leave the lists as they are.
	ActionNone Action = "none"
	// ActionAcceptEnforce: add the family to the accept list and to the
	// enforce pre-authorization list.
	ActionAcceptEnforce Action = "accept_enforce"
	// ActionAccept: add the family to the accept list only. An automatic
	// accept pre-authorizes enforcement only for a family the verified
	// grant's authority governs (FamilyFacts.GrantGoverns); any other family
	// is accepted, and an enforce-mode body for it installs inert.
	ActionAccept Action = "accept"
	// ActionAsk: the operator has not answered; show the question (and the
	// remedy command) and change nothing.
	ActionAsk Action = "ask"
)

// FamilyFacts are the facts Decide reads for one family.
type FamilyFacts struct {
	// Class is the node's class (Classify).
	Class NodeClass
	// Team is the team node's recorded one-time answer (ignored for every
	// other class).
	Team TeamChoice
	// Linked is true when this build links the family's compiler. A family
	// it cannot compile is never written: an older binary that does not
	// know the name refuses the whole config file.
	Linked bool
	// Published is true when the organization delivers a verified body for
	// the family (the poller saw it, or the node holds it).
	Published bool
	// Accepted and Preauthorized are the node's current config lists, as
	// they count for THIS enrolment: the boundary passes Accepted=false for
	// a family the lists carry with no decision recorded under the current
	// enrolment identity and no governing grant authority (a leftover from
	// an earlier enrolment, or a hand edit made before it), so such a family
	// is asked about again and never taken as already accepted.
	Accepted      bool
	Preauthorized bool
	// Recorded is the decision recorded for this family under this
	// enrolment.
	Recorded Decision
	// RecordedAuto is true when Recorded was made automatically (an
	// organization of one, or a team's one-time yes) rather than by the
	// operator. An automatic accept that a later grant authorizes further
	// is raised; an operator's decision never is.
	RecordedAuto bool
	// GrantGoverns is true when the verified grant's authority governs the
	// family (govern.ManagedGovernedFamilies of a grant that re-verifies).
	// It is the defence-in-depth bound on every AUTOMATIC accept: enforce
	// mode is pre-authorized automatically only for such a family.
	GrantGoverns bool
	// OwnerAcknowledged is true when the owner was told that this machine
	// accepts its organization's policy automatically: the disclosure was
	// printed at enrolment, or the owner answered `accept --published`.
	// Until then an owner node asks (the one-time disclosure), so a machine
	// raised to the owner class after an upgrade never changes silently.
	OwnerAcknowledged bool
}

// automatic reports whether this node accepts published families without a
// per-family answer: an organization of one, or a team that said yes once.
func (f FamilyFacts) automatic() bool {
	return f.Class == ClassOwner || f.Team == TeamAcceptPublished
}

// Outcome is Decide's answer: the action and the name of the row that chose
// it (for logs, status and tests).
type Outcome struct {
	Action Action
	Rule   string
}

// familyRule is one row of familyRules.
type familyRule struct {
	name   string
	when   func(FamilyFacts) bool
	action Action
}

// familyRules is walked top-down; the first row whose when holds decides.
// One test case per row (policyaccept_test.go).
var familyRules = []familyRule{
	// An individual or unenrolled node's lists are its operator's own.
	{"not enrolled", func(f FamilyFacts) bool { return f.Class == ClassUnenrolled }, ActionNone},
	{"individual tenancy", func(f FamilyFacts) bool { return f.Class == ClassIndividual }, ActionNone},
	// Without an accepted managed grant nothing was consented to.
	{"no accepted managed grant", func(f FamilyFacts) bool { return f.Class == ClassManagedNoConsent }, ActionNone},
	{"family not linked in this build", func(f FamilyFacts) bool { return !f.Linked }, ActionNone},
	{"organization does not publish it", func(f FamilyFacts) bool { return !f.Published }, ActionNone},
	// A recorded decline always wins: a declined family is never re-added.
	{"declined", func(f FamilyFacts) bool { return f.Recorded == DecisionDeclined }, ActionNone},
	// The operator's own recorded decision always wins: a family accepted
	// without enforcement is not raised.
	{"operator decision recorded", func(f FamilyFacts) bool { return f.Recorded != DecisionNone && !f.RecordedAuto }, ActionNone},
	// A family accepted automatically and then removed by hand is not put
	// back.
	{"automatic accept removed by hand", func(f FamilyFacts) bool { return f.RecordedAuto && !f.Accepted }, ActionNone},
	{"already accepted with enforcement", func(f FamilyFacts) bool { return f.Accepted && f.Preauthorized }, ActionNone},
	// "Accept nothing automatically" (`decline --published`), from a team
	// or an owner.
	{"automatic accept declined", func(f FamilyFacts) bool { return f.Team == TeamDeclined }, ActionNone},
	// An owner node that was never told asks once: the disclosure.
	{"organization of one, not yet disclosed", func(f FamilyFacts) bool { return f.Class == ClassOwner && !f.OwnerAcknowledged }, ActionAsk},
	// Defence in depth: an automatic accept pre-authorizes enforcement only
	// for a family the verified grant's authority governs.
	{"accepted as far as the grant authorizes", func(f FamilyFacts) bool { return f.automatic() && !f.GrantGoverns && f.Accepted }, ActionNone},
	{"automatic accept, enforcement not authorized by the grant", func(f FamilyFacts) bool { return f.automatic() && !f.GrantGoverns }, ActionAccept},
	// Organization of one: the publisher is the developer.
	{"organization of one", func(f FamilyFacts) bool { return f.Class == ClassOwner }, ActionAcceptEnforce},
	{"team accepted once", func(f FamilyFacts) bool { return f.Team == TeamAcceptPublished }, ActionAcceptEnforce},
	// A team family the operator already accepted by hand, without
	// enforcement, is their choice; do not ask about it again.
	{"team family accepted by hand", func(f FamilyFacts) bool { return f.Accepted }, ActionNone},
	{"team undecided", func(FamilyFacts) bool { return true }, ActionAsk},
}

// Decide returns what to do for one family.
func Decide(f FamilyFacts) Outcome {
	for _, r := range familyRules {
		if r.when(f) {
			return Outcome{Action: r.action, Rule: r.name}
		}
	}
	return Outcome{Action: ActionNone, Rule: "no rule"}
}

// RuleNames lists the family rows in order (tests and docs read it).
func RuleNames() []string {
	out := make([]string, len(familyRules))
	for i, r := range familyRules {
		out[i] = r.name
	}
	return out
}

// State is how one family stands on a node, for status displays. It is a
// closed vocabulary: surfaces render it through their own word tables.
type State string

// State values.
const (
	// StateEnforced: accepted with enforcement pre-authorized.
	StateEnforced State = "accepted_enforce"
	// StateAccepted: accepted; an enforce-mode body installs inert.
	StateAccepted State = "accepted"
	// StateDeclined: the operator declined it for this enrolment.
	StateDeclined State = "declined"
	// StateNotAccepted: not accepted and not declined.
	StateNotAccepted State = "not_accepted"
)

// StateOf returns a family's State from the config lists and the recorded
// decision. The config is the truth for accepted families (a hand edit
// counts); a recorded decline marks a family that is not accepted.
func StateOf(accepted, preauthorized bool, recorded Decision) State {
	switch {
	case accepted && preauthorized:
		return StateEnforced
	case accepted:
		return StateAccepted
	case recorded == DecisionDeclined:
		return StateDeclined
	default:
		return StateNotAccepted
	}
}
