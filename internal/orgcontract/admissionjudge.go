package orgcontract

// admissionjudge.go: the content-free answer to "can this node judge an AI
// Apps admission policy's judged criteria, and with whose judge?", derived
// from the capability tokens a node already sends on every policy-ack
// (PolicyStateReport.LiveCapabilities). No new wire field: the org server
// derives this at ingest and stores the enum, never the list.

// AdmissionJudgeCapability is the capability token a node advertises when
// an admission judge is wired (its own model, or the org judge relay); the
// org server derives it from a judged admission.input body as a required
// capability (admission.ValidateRuntimeCaps on the node).
const AdmissionJudgeCapability = "judge"

// AdmissionJudgeOrgRelayCapability is advertised beside
// AdmissionJudgeCapability when the node's judge is the organization's,
// reached through the org judge relay (a managed machine's default, or
// use_org_relay). It lets the admin see that such a machine judges only
// while the organization has an admission judge provider. A capability
// token only: no policy body requires it.
const AdmissionJudgeOrgRelayCapability = "judge_route:org_relay"

// The admission-judge readiness enum stored per node.
const (
	// AdmissionJudgeYes: the node judges with its own judge.
	AdmissionJudgeYes = "yes"
	// AdmissionJudgeOrgRelay: the node judges through the organization's
	// judge (the org relay), so it judges only while the organization has
	// an admission judge provider.
	AdmissionJudgeOrgRelay = "org_relay"
	// AdmissionJudgeNo: the node reported its capabilities and the judge
	// is not among them; a judged admission.input version is refused there
	// (capability_mismatch) and the node keeps its last accepted version.
	AdmissionJudgeNo = "no"
	// AdmissionJudgeUnknown: the node sent no capability list (an agent
	// older than the capability report).
	AdmissionJudgeUnknown = ""
)

// admissionJudgeReadinessRules is the readiness table, walked top down over
// the reported token set: no list is unknown, the judge plus the org-relay
// token is org_relay, the judge alone is yes, any other list is no.
var admissionJudgeReadinessRules = []struct {
	match func(listed bool, caps map[string]bool) bool
	value string
}{
	{func(listed bool, _ map[string]bool) bool { return !listed }, AdmissionJudgeUnknown},
	{func(_ bool, c map[string]bool) bool {
		return c[AdmissionJudgeCapability] && c[AdmissionJudgeOrgRelayCapability]
	}, AdmissionJudgeOrgRelay},
	{func(_ bool, c map[string]bool) bool { return c[AdmissionJudgeCapability] }, AdmissionJudgeYes},
	{func(bool, map[string]bool) bool { return true }, AdmissionJudgeNo},
}

// AdmissionJudgeReadiness maps a node's reported live capabilities onto the
// readiness enum (admissionJudgeReadinessRules).
func AdmissionJudgeReadiness(liveCapabilities []string) string {
	caps := make(map[string]bool, len(liveCapabilities))
	for _, c := range liveCapabilities {
		caps[c] = true
	}
	for _, r := range admissionJudgeReadinessRules {
		if r.match(len(liveCapabilities) > 0, caps) {
			return r.value
		}
	}
	return AdmissionJudgeNo
}
