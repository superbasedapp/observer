package govern

// judgeroute.go: which judge decides an AI Apps admission check's JUDGED
// criteria on this node (the "Custom (judged)" criterion type).
//
// An org admin authors judged criteria on the org dashboard and sets up the
// judge provider there too. A machine judges with its own
// [observability.admission.judge] / [observability.judge] model, or sends the
// judgement to the organization's judge through the org relay
// (POST /api/agent/judge). Before this rule a managed machine with no local
// judge had neither: it refused every judged admission.input version as
// capability_mismatch and kept enforcing the last version it had accepted,
// which looked like keyword matching to the admin.
//
// Composition, in this order (judgeRouteRules, one test case per row):
//
//  1. Not a managed node, or its grant is refused (any refusedGrantStates
//     state): the machine's own config decides. An individual node stays
//     opt-in (use_org_relay); nothing the organization publishes can send
//     its prompts off the machine.
//  2. The machine configures its own judge (a model, or use_org_relay =
//     true): that config wins. A managed developer who points at a local
//     model keeps it. use_org_relay = false cannot be told apart from an
//     unset key (a TOML bool has no "unset"), so it does NOT opt a managed
//     machine out of rule 4; a machine that must keep its prompts local
//     names a local judge model instead.
//  3. A managed node whose enterprise-content grant is not in force
//     (EnterpriseContentInForce: no extract.managed, or the org lowered
//     full_content in its signed governance body): the machine's own config
//     decides, as on an individual node. The relay sends prompt content to
//     the organization, so it rides only where content already ships.
//  4. Otherwise, on a managed node: the organization's judge, through the
//     org relay. That machine already ships full content to its
//     organization (CLAUDE.md "ENTERPRISE / ORG-MANAGED NODES SHIP FULL
//     CONTENT"), so the relay's content flow adds no new disclosure class.
//
// This decides only WHICH judge runs. Whether a judged criterion is enforced
// or observed stays the admission.input family's own mode and the
// enforce.admission authority's business.

// JudgeRoute is which judge decides an admission check's judged criteria.
type JudgeRoute string

const (
	// JudgeRouteLocal: the machine's own judge config decides (it may be
	// a local model, use_org_relay, or no judge at all).
	JudgeRouteLocal JudgeRoute = "local"
	// JudgeRouteOrgRelay: the organization's judge, through the org relay.
	JudgeRouteOrgRelay JudgeRoute = "org_relay"
)

// JudgeRouteSource says which rule decided the route.
type JudgeRouteSource string

const (
	// JudgeRouteSourceNotManaged: rule 1, not a managed node.
	JudgeRouteSourceNotManaged JudgeRouteSource = "not_managed"
	// JudgeRouteSourceLocalConfig: rule 2, the machine configures a judge.
	JudgeRouteSourceLocalConfig JudgeRouteSource = "local_config"
	// JudgeRouteSourceNoContentGrant: rule 3, a managed node whose
	// enterprise-content grant is not in force keeps its own config.
	JudgeRouteSourceNoContentGrant JudgeRouteSource = "no_content_grant"
	// JudgeRouteSourceManagedDefault: rule 4, the managed default.
	JudgeRouteSourceManagedDefault JudgeRouteSource = "managed_default"
)

// JudgeRouteVerdict is the resolved route and the rule behind it.
type JudgeRouteVerdict struct {
	Route  JudgeRoute       `json:"route"`
	Source JudgeRouteSource `json:"source"`
}

type judgeRouteInput struct {
	managed        bool
	contentInForce bool
	localJudge     bool
}

type judgeRouteRule struct {
	match  func(in judgeRouteInput) bool
	route  JudgeRoute
	source JudgeRouteSource
}

var judgeRouteRules = []judgeRouteRule{
	{func(in judgeRouteInput) bool { return !in.managed }, JudgeRouteLocal, JudgeRouteSourceNotManaged},
	{func(in judgeRouteInput) bool { return in.localJudge }, JudgeRouteLocal, JudgeRouteSourceLocalConfig},
	{func(in judgeRouteInput) bool { return !in.contentInForce }, JudgeRouteLocal, JudgeRouteSourceNoContentGrant},
	{func(judgeRouteInput) bool { return true }, JudgeRouteOrgRelay, JudgeRouteSourceManagedDefault},
}

// AdmissionJudgeRoute resolves which judge decides this node's judged
// admission criteria (the rules above). localJudge reports whether the
// machine's own config names a judge (a model, or use_org_relay = true).
func (e Effective) AdmissionJudgeRoute(localJudge bool) JudgeRouteVerdict {
	in := judgeRouteInput{
		managed:        e.Managed && !e.GrantRefused(),
		contentInForce: e.EnterpriseContentInForce(),
		localJudge:     localJudge,
	}
	for _, r := range judgeRouteRules {
		if r.match(in) {
			return JudgeRouteVerdict{Route: r.route, Source: r.source}
		}
	}
	return JudgeRouteVerdict{Route: JudgeRouteLocal, Source: JudgeRouteSourceNotManaged}
}
