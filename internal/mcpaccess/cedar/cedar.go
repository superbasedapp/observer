package cedar

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
)

// Namespace is the Cedar namespace every exported entity type and action
// lives in.
const Namespace = "SuperbasedMCP"

// Bundle is one export: the Cedar policy set, the schema it validates
// against, and the notes that say where the export is narrower than the
// PDP or where the PDP owns a step Cedar cannot take.
type Bundle struct {
	// Policies is the Cedar policy set (.cedar text).
	Policies string
	// Schema is the Cedar schema (human-readable .cedarschema text). It does
	// not depend on the spec.
	Schema string
	// Notes are the lint warnings Normalize carried and one line per
	// rendering decision an operator should know about, in grant order.
	Notes []string
}

// Export normalizes spec at now (unix seconds; 0 = no expiry check) and
// renders the Cedar bundle. A lint error is returned as is (*mcpaccess.
// LintError). The output is deterministic: the same spec renders the same
// bytes.
func Export(spec mcpaccess.Spec, now int64) (Bundle, error) {
	n, err := mcpaccess.Normalize(spec, now)
	if err != nil {
		return Bundle{}, err
	}
	return exportNormalized(n)
}

// Schema returns the Cedar schema of the export (the same text as
// Bundle.Schema).
func Schema() string { return schemaText }

const schemaText = `// Cedar schema of the Agent Access grant export (internal/mcpaccess/cedar).
// The policy decision point (PDP) is the authority; this schema is the
// request shape an external Cedar evaluator needs to replay its grants.
namespace SuperbasedMCP {
  // A published virtual server (mcp_virtual_server); the entity id is the
  // vserver id.
  entity VServer {
    slug: String,
    audience: String
  };
  // A member server; the entity id is the registry server id, target its
  // agentgateway MCP target name.
  entity Server in [VServer] {
    target: String
  };
  // The tool a tools/call addresses (a member of its server and vserver).
  entity Tool in [Server, VServer] {
    name: String
  };
  // The MCP resource a resources/read addresses.
  entity Resource in [Server, VServer] {
    name: String
  };
  // The name a PDP-owned action (discover, list, subscribe) addresses.
  entity Item in [Server, VServer] {
    name: String
  };
  // One argument of the call, the entity id its dot path inside
  // params.arguments ("repo.owner", "files.0"). json is the value's
  // canonical JSON (decoded then re-encoded with encoding/json: object keys
  // sorted, numbers as float64, no insignificant space); str is set for a
  // string, bool for a boolean, num for an integral number with
  // |value| <= 2^53. An argument the call does not carry is absent from
  // context.arguments.
  entity Arg {
    json?: String,
    str?: String,
    num?: Long,
    bool?: Bool
  };
  // The caller, in the vocabulary of the minted at+jwt claims. An optional
  // attribute is absent when the token does not carry the claim.
  // team_ids is present only when the server-side roster claim is
  // (sbo_team_ids); team_overflow is sbo_team_overflow.
  entity Principal {
    issuer: String,
    org: String,
    audience: Set<String>,
    policy_gen: Long,
    sub: String,
    client_id?: String,
    product?: String,
    agent_kind?: String,
    env?: String,
    ws?: String,
    groups: Set<String>,
    team_ids?: Set<String>,
    team_overflow: Bool,
    project_hash?: String,
    cred_assurance?: String,
    client_attestation?: String
  };
  // arguments: the Arg entities of the call. session_taints: the taint
  // names the caller's session carries, absent when the evaluator cannot
  // prove the session clean. approved: an approval for this exact call was
  // redeemed (ask). judge_verdict: the judge's verdict for this call
  // ("allow" or "deny"; "" when no judge ran).
  type Context = {
    arguments: Set<Arg>,
    session_taints?: Set<String>,
    approved: Bool,
    judge_verdict: String
  };
  action "discover", "list", "subscribe" appliesTo {
    principal: [Principal],
    resource: [Item],
    context: Context
  };
  action "tools/call" appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
  };
  action "resources/read" appliesTo {
    principal: [Principal],
    resource: [Resource],
    context: Context
  };
}
`

// actionRow maps one grantable mcpaccess action onto its Cedar action and
// resource entity type.
type actionRow struct {
	action mcpaccess.Action
	name   string
	entity string
}

// actionTable is the closed action map. The task actions are absent:
// Lint refuses every task-action grant (feature_unavailable), so they never
// reach the exporter.
var actionTable = []actionRow{
	{action: mcpaccess.ActionDiscover, name: "discover", entity: "Item"},
	{action: mcpaccess.ActionList, name: "list", entity: "Item"},
	{action: mcpaccess.ActionSubscribe, name: "subscribe", entity: "Item"},
	{action: mcpaccess.ActionCall, name: "tools/call", entity: "Tool"},
	{action: mcpaccess.ActionRead, name: "resources/read", entity: "Resource"},
}

func actionFor(a mcpaccess.Action) (actionRow, bool) {
	for _, r := range actionTable {
		if r.action == a {
			return r, true
		}
	}
	return actionRow{}, false
}

// subjectRow maps one subject kind onto its Principal attribute (the
// mcpaccess subjectClaims table, restated in the Cedar vocabulary).
type subjectRow struct {
	kind mcpaccess.SubjectKind
	attr string
	// list marks a Set<String> attribute (membership, not equality).
	list bool
	// optional marks an attribute the schema declares with "?".
	optional bool
	// attested marks a product-scoped kind: honoured only at an attested
	// client attestation (R2).
	attested bool
	// gated marks a P11(e) context-gated kind: an absent attribute is NO
	// context (fail closed), not "no value".
	gated bool
	// overflowAttr is the Bool attribute that makes a present context claim
	// untrusted (team: team_overflow).
	overflowAttr string
	// declared marks the kind whose absent context falls back to the
	// vserver's declared scope (project).
	declared bool
}

var subjectTable = []subjectRow{
	{kind: mcpaccess.SubjectUser, attr: "sub"},
	{kind: mcpaccess.SubjectProduct, attr: "product", optional: true, attested: true},
	{kind: mcpaccess.SubjectAgentDef, attr: "client_id", optional: true},
	{kind: mcpaccess.SubjectAgentKind, attr: "agent_kind", optional: true},
	{kind: mcpaccess.SubjectEnv, attr: "env", optional: true},
	{kind: mcpaccess.SubjectWorkspace, attr: "ws", optional: true},
	{kind: mcpaccess.SubjectGroup, attr: "groups", list: true},
	{kind: mcpaccess.SubjectTeam, attr: "team_ids", list: true, optional: true, gated: true, overflowAttr: "team_overflow"},
	{kind: mcpaccess.SubjectProject, attr: "project_hash", optional: true, gated: true, declared: true},
}

func subjectFor(k mcpaccess.SubjectKind) (subjectRow, bool) {
	for _, r := range subjectTable {
		if r.kind == k {
			return r, true
		}
	}
	return subjectRow{}, false
}

// failClosed reports whether an effect MATCHES with no trusted ABAC
// context (mcpaccess failClosedEffect): deny, ask and judge do, allow never.
func failClosed(e mcpaccess.Effect) bool { return e != mcpaccess.EffectAllow }

// policy is one Cedar policy before rendering.
type policy struct {
	annotations [][2]string
	effect      string // permit | forbid
	principal   string
	action      string
	resource    string
	when        []string
	unless      []string
}

func (p policy) render(b *strings.Builder) {
	for _, a := range p.annotations {
		fmt.Fprintf(b, "@%s(%s)\n", a[0], cedarString(a[1]))
	}
	fmt.Fprintf(b, "%s (\n  %s,\n  %s,\n  %s\n)", p.effect, p.principal, p.action, p.resource)
	clause := func(kw string, parts []string) {
		if len(parts) == 0 {
			return
		}
		fmt.Fprintf(b, "\n%s {\n  %s\n}", kw, strings.Join(parts, " &&\n  "))
	}
	clause("when", p.when)
	clause("unless", p.unless)
	b.WriteString(";\n")
}

func entityRef(typ, id string) string { return Namespace + "::" + typ + "::" + cedarString(id) }

func cedarList(vs []string) string {
	q := make([]string, len(vs))
	for i, v := range vs {
		q[i] = cedarString(v)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func exportNormalized(n mcpaccess.Normalized) (Bundle, error) {
	var b strings.Builder
	var notes []string
	for _, p := range n.Problems {
		notes = append(notes, "lint "+p.String())
	}
	fmt.Fprintf(&b, "// Cedar policy set exported from the Agent Access grants\n")
	fmt.Fprintf(&b, "// (internal/mcpaccess/cedar); validate it against the export's schema.\n")
	fmt.Fprintf(&b, "// org %s, policy_gen %d. No permit applies = denied (default deny).\n", cedarString(n.Registry.Org), n.Registry.PolicyGen)
	for _, p := range invariantPolicies(n.Registry) {
		b.WriteString("\n")
		p.render(&b)
	}
	gated := false
	for _, g := range n.Grants {
		v, ok := n.Registry.VServerByID(g.Resource.VServer)
		if !ok {
			return Bundle{}, fmt.Errorf("cedar.Export: grant %s names unknown vserver %q", g.ID, g.Resource.VServer)
		}
		ps, gnotes, err := grantPolicies(g, v)
		if err != nil {
			return Bundle{}, err
		}
		for _, p := range ps {
			if p.effect == "forbid" && g.Effect != mcpaccess.EffectDeny {
				gated = true
			}
			b.WriteString("\n")
			p.render(&b)
		}
		notes = append(notes, gnotes...)
	}
	if gated {
		notes = append(notes, "gate forbids: the PDP applies the gate (approval, judge verdict, argument predicates, session taints) of the ONE strongest matching grant; Cedar has no strongest match, so each gated grant also forbids a matching request whose gate does not hold. A lower-precedence allow cannot widen past it, and a weaker grant's failed gate can refuse a request the PDP admits (narrower, never wider)")
	}
	return Bundle{Policies: b.String(), Schema: schemaText, Notes: notes}, nil
}

// invariantPolicies renders the CEL require rules as forbids: issuer, org
// and the policy_gen floor for every request, then the exact single
// audience per vserver.
func invariantPolicies(r mcpaccess.Registry) []policy {
	out := []policy{{
		annotations: [][2]string{{"id", "sbo:require:issuer_org_policy_gen"}},
		effect:      "forbid",
		principal:   "principal", action: "action", resource: "resource",
		unless: []string{
			"principal.issuer == " + cedarString(r.Issuer),
			"principal.org == " + cedarString(r.Org),
			"principal.policy_gen >= " + strconv.FormatInt(r.PolicyGen, 10),
		},
	}}
	for _, v := range r.VServers {
		out = append(out, policy{
			annotations: [][2]string{{"id", "sbo:require:audience:" + v.ID}},
			effect:      "forbid",
			principal:   "principal", action: "action",
			resource: "resource in " + entityRef("VServer", v.ID),
			unless:   []string{"principal.audience == " + cedarList([]string{r.AudienceOf(v)})},
		})
	}
	return out
}

// grantPolicies renders one normalized grant: a forbid for a deny; a permit
// (plus its gate forbid when the grant is gated) otherwise.
func grantPolicies(g mcpaccess.Grant, v mcpaccess.VServer) ([]policy, []string, error) {
	act, ok := actionFor(g.Action)
	if !ok {
		return nil, nil, fmt.Errorf("cedar.Export: grant %s: action %q has no Cedar action", g.ID, g.Action)
	}
	match, err := matchParts(g, v)
	if err != nil {
		return nil, nil, err
	}
	base := policy{
		annotations: [][2]string{
			{"id", g.ID},
			{"effect", string(g.Effect)},
			{"hierarchy_level", strconv.Itoa(g.HierarchyLevel)},
			{"ord", strconv.Itoa(g.Ord)},
			{"audit_class", g.AuditClass},
		},
		principal: "principal is " + Namespace + "::Principal",
		action:    "action == " + entityRef("Action", act.name),
		resource:  "resource is " + Namespace + "::" + act.entity + " in " + entityRef("VServer", v.ID),
	}
	if g.Effect == mcpaccess.EffectDeny {
		p := base
		p.effect, p.when = "forbid", match
		return []policy{p}, nil, nil
	}

	var notes []string
	var gate, inexpressible []string
	extra := [][2]string{}
	for i, pr := range g.Conditions.PDPArgs() {
		expr, why, note := argExpr(pr)
		if why != "" {
			inexpressible = append(inexpressible, fmt.Sprintf("args[%d] %s", i, pr.Op))
			notes = append(notes, fmt.Sprintf("grant %s: args[%d] (%s %s) is not expressible in Cedar (%s): the permit can never apply and its gate forbid refuses every request the grant matches (fail closed)", cedarString(g.ID), i, cedarString(pr.Path), pr.Op, why))
			continue
		}
		gate = append(gate, expr)
		if note != "" {
			notes = append(notes, fmt.Sprintf("grant %s: args[%d] (%s %s): %s", cedarString(g.ID), i, cedarString(pr.Path), pr.Op, note))
		}
	}
	if ts := g.Conditions.PDPTaints(); len(ts) > 0 {
		gate = append(gate, "(context has session_taints && !context.session_taints.containsAny("+cedarList(ts)+"))")
	}
	switch g.Effect {
	case mcpaccess.EffectAsk:
		gate = append(gate, "context.approved == true")
		extra = append(extra, [2]string{"pdp_owned", "approval"})
		notes = append(notes, fmt.Sprintf("grant %s: effect ask has no Cedar equivalent; rendered as a permit gated on context.approved == true. The PDP owns the approval (it parks the exact call and redeems the approved retry)", cedarString(g.ID)))
	case mcpaccess.EffectJudge:
		gate = append(gate, `context.judge_verdict == "allow"`)
		extra = append(extra, [2]string{"pdp_owned", "judge"})
		if j := g.Conditions.PDPJudge(); j != nil && strings.TrimSpace(j.Criterion) != "" {
			extra = append(extra, [2]string{"judge_criterion", strings.TrimSpace(j.Criterion)})
		}
		notes = append(notes, fmt.Sprintf("grant %s: effect judge has no Cedar equivalent; rendered as a permit gated on context.judge_verdict == \"allow\". The PDP owns the judge call (the grant's criterion, the org's judge) and fails closed on every judge error", cedarString(g.ID)))
	}
	if rs := g.Conditions.PDPResultScan(); rs != nil {
		dets := "all detectors"
		if len(rs.Detectors) > 0 {
			dets = strings.Join(rs.Detectors, ",")
		}
		extra = append(extra, [2]string{"result_scan", string(rs.Action) + ": " + dets})
		notes = append(notes, fmt.Sprintf("grant %s: result_scan (%s) acts on the call's result, not on the decision; it is an annotation only and the PDP runs it", cedarString(g.ID), rs.Action))
	}
	if len(inexpressible) > 0 {
		extra = append(extra, [2]string{"inexpressible", strings.Join(inexpressible, "; ")})
	}

	permit := base
	permit.annotations = append(append([][2]string(nil), base.annotations...), extra...)
	permit.effect = "permit"
	permit.when = append(append([]string(nil), match...), gate...)
	if len(inexpressible) > 0 {
		permit.unless = []string{"true"}
	}
	out := []policy{permit}
	if len(gate) == 0 && len(inexpressible) == 0 {
		return out, notes, nil
	}
	forbid := base
	forbid.annotations = append([][2]string{{"id", g.ID + ":gate"}, {"gate_of", g.ID}}, base.annotations[1:]...)
	forbid.annotations = append(forbid.annotations, extra...)
	forbid.effect = "forbid"
	forbid.when = match
	if len(inexpressible) == 0 {
		forbid.unless = []string{strings.Join(gate, " &&\n  ")}
	}
	return append(out, forbid), notes, nil
}

// matchParts renders "this grant applies to this request": subject,
// floors, then the resource (server / snapshot / name).
func matchParts(g mcpaccess.Grant, v mcpaccess.VServer) ([]string, error) {
	var parts []string
	if g.Subject.Kind != mcpaccess.SubjectAny && g.Subject.Kind != "" {
		row, ok := subjectFor(g.Subject.Kind)
		if !ok {
			return nil, fmt.Errorf("cedar.Export: grant %s: subject kind %q has no Principal attribute", g.ID, g.Subject.Kind)
		}
		parts = append(parts, subjectExpr(row, g, v))
		if row.attested {
			parts = append(parts, "(principal has client_attestation && "+cedarList(mcpaccess.ProductAttestations)+".contains(principal.client_attestation))")
		}
	}
	if f := g.Conditions.RequiresCredAssurance; f != "" {
		parts = append(parts, "(principal has cred_assurance && "+cedarList(mcpaccess.AcceptedAtLeast(mcpaccess.CredAssuranceRanks, f))+".contains(principal.cred_assurance))")
	}
	if f := g.Conditions.RequiresClientAttestation; f != "" {
		parts = append(parts, "(principal has client_attestation && "+cedarList(mcpaccess.AcceptedAtLeast(mcpaccess.ClientAttestationRanks, f))+".contains(principal.client_attestation))")
	}
	return append(parts, resourceParts(g, v)...), nil
}

func subjectExpr(row subjectRow, g mcpaccess.Grant, v mcpaccess.VServer) string {
	attr := "principal." + row.attr
	var match string
	if row.list {
		match = attr + ".contains(" + cedarString(g.Subject.Value) + ")"
	} else {
		match = attr + " == " + cedarString(g.Subject.Value)
	}
	has := "principal has " + row.attr
	if !row.gated {
		if row.optional {
			return "(" + has + " && " + match + ")"
		}
		return match
	}
	absent := failClosed(g.Effect)
	if row.declared && len(v.Projects) > 0 {
		absent = contains(v.Projects, g.Subject.Value)
	}
	present := match
	if row.overflowAttr != "" {
		if absent {
			present = "(principal." + row.overflowAttr + " || " + match + ")"
		} else {
			present = "!principal." + row.overflowAttr + " && " + match
		}
	}
	if absent {
		return "(if " + has + " then " + present + " else true)"
	}
	return "(" + has + " && " + present + ")"
}

// resourceParts renders the resource selector beyond the scope's vserver:
// the R9.8 snapshot allowlist (tools/call), else the server narrowing, then
// the name.
func resourceParts(g mcpaccess.Grant, v mcpaccess.VServer) []string {
	nameEq := "resource.name == " + cedarString(g.Resource.Name)
	if mcpaccess.SnapshotScoped(g.Action) {
		if expr, ok := snapshotExpr(g, v); ok {
			if expr == "false" || g.Resource.AnyName() {
				return []string{expr}
			}
			return []string{nameEq, expr}
		}
	}
	var parts []string
	if g.Resource.Server != "" {
		id := g.Resource.Server
		if s, ok := v.ServerByRef(g.Resource.Server); ok {
			id = s.ID
		}
		parts = append(parts, "resource in "+entityRef("Server", id))
	}
	if !g.Resource.AnyName() {
		parts = append(parts, nameEq)
	}
	return parts
}

// snapshotExpr is the Cedar twin of mcpaccess's CEL snapshotExpr: a
// disjunction over the members the grant can reach, ok=false when none of
// them is pinned (the name-only rendering applies), "false" when no member
// can serve the grant.
func snapshotExpr(g mcpaccess.Grant, v mcpaccess.VServer) (string, bool) {
	var cands []mcpaccess.Server
	if g.Resource.Server != "" {
		if s, ok := v.ServerByRef(g.Resource.Server); ok {
			cands = []mcpaccess.Server{s}
		}
	} else {
		cands = v.Servers
	}
	pinned := false
	for _, s := range cands {
		if s.Pinned() {
			pinned = true
		}
	}
	if !pinned {
		return "", false
	}
	var alts []string
	for _, s := range cands {
		member := "resource in " + entityRef("Server", s.ID)
		switch {
		case !s.Pinned():
			alts = append(alts, member)
		case g.Resource.AnyName():
			if len(s.Snapshot.Tools) == 0 {
				continue
			}
			alts = append(alts, "("+member+" && "+cedarList(sortedCopy(s.Snapshot.Tools))+".contains(resource.name))")
		case s.Snapshot.Approves(g.Resource.Name):
			alts = append(alts, member)
		}
	}
	switch len(alts) {
	case 0:
		return "false", true
	case 1:
		return alts[0], true
	}
	return "(" + strings.Join(alts, " || ") + ")", true
}

// argExpr renders one argument predicate. why != "" marks a predicate
// Cedar cannot express; note != "" is a narrowing the caller reports.
func argExpr(p mcpaccess.ArgPredicate) (expr, why, note string) {
	a := entityRef("Arg", p.Path)
	bound := "context.arguments.contains(" + a + ")"
	wrap := func(body string) string { return "(" + bound + " && " + body + ")" }
	switch p.Op {
	case mcpaccess.ArgEquals:
		return wrap(literalTest(a, []json.RawMessage{p.Value})), "", ""
	case mcpaccess.ArgIn:
		return wrap(literalTest(a, p.Values)), "", ""
	case mcpaccess.ArgPrefix:
		return wrap(a + " has str && " + a + ".str like " + cedarPrefixPattern(p.Prefix)), "", ""
	case mcpaccess.ArgRange:
		parts := []string{a + " has num"}
		if p.Min != nil {
			lo := math.Ceil(*p.Min)
			switch {
			case lo > maxExactLong:
				return "false", "", "the lower bound is above 2^53, where Arg.num is never set: the predicate cannot hold"
			case lo >= -maxExactLong:
				parts = append(parts, a+".num >= "+longLiteral(lo))
			}
		}
		if p.Max != nil {
			hi := math.Floor(*p.Max)
			switch {
			case hi < -maxExactLong:
				return "false", "", "the upper bound is below -2^53, where Arg.num is never set: the predicate cannot hold"
			case hi <= maxExactLong:
				parts = append(parts, a+".num <= "+longLiteral(hi))
			}
		}
		return wrap(strings.Join(parts, " && ")), "", "Arg.num carries integral values with |value| <= 2^53 only; a non-integral or larger argument does not satisfy the policy (narrower than the PDP's float range)"
	case mcpaccess.ArgRegex:
		return "", "Cedar has no regular expressions", ""
	case mcpaccess.ArgSize:
		return "", "Cedar has no string, set or record length function", ""
	}
	return "", fmt.Sprintf("unknown op %q", p.Op), ""
}

// maxExactLong is 2^53: the largest magnitude a float64 holds every
// integer up to, and the bound Arg.num is documented under.
const maxExactLong = 1 << 53

func longLiteral(f float64) string { return strconv.FormatInt(int64(f), 10) }

// literalTest renders an eq / in test against JSON literals: by the str
// attribute when every literal is a string, by the bool attribute when
// every literal is a boolean, else by the canonical json attribute (the
// PDP's own comparison form).
func literalTest(a string, vals []json.RawMessage) string {
	var strs, canon []string
	var bools []bool
	allStr, allBool := true, true
	for _, raw := range vals {
		var x any
		_ = json.Unmarshal(raw, &x) // lint validated every literal
		switch t := x.(type) {
		case string:
			strs = append(strs, t)
			allBool = false
		case bool:
			bools = append(bools, t)
			allStr = false
		default:
			allStr, allBool = false, false
		}
		c, _ := json.Marshal(x)
		canon = append(canon, string(c))
	}
	one := len(vals) == 1
	switch {
	case allStr && one:
		return a + " has str && " + a + ".str == " + cedarString(strs[0])
	case allStr:
		return a + " has str && " + cedarList(strs) + ".contains(" + a + ".str)"
	case allBool && one:
		return a + " has bool && " + a + ".bool == " + strconv.FormatBool(bools[0])
	case allBool:
		bs := make([]string, len(bools))
		for i, v := range bools {
			bs[i] = strconv.FormatBool(v)
		}
		return a + " has bool && [" + strings.Join(bs, ", ") + "].contains(" + a + ".bool)"
	case one:
		return a + " has json && " + a + ".json == " + cedarString(canon[0])
	}
	return a + " has json && " + cedarList(canon) + ".contains(" + a + ".json)"
}

// cedarString renders s as a Cedar double-quoted string literal: a
// backslash and a double quote are escaped, \n \r \t by name, every other
// control or non-printable rune (and each byte of invalid UTF-8, as the
// replacement character) as \u{hex}.
func cedarString(s string) string { return `"` + escapeCedar(s, false) + `"` }

// cedarPrefixPattern renders a like pattern matching every string that
// starts with prefix: the prefix with each literal '*' escaped as \*, then
// the wildcard.
func cedarPrefixPattern(prefix string) string { return `"` + escapeCedar(prefix, true) + `*"` }

func escapeCedar(s string, likePattern bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		i += w
		switch {
		case r == utf8.RuneError && w == 1:
			b.WriteString(`\u{fffd}`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '*' && likePattern:
			b.WriteString(`\*`)
		case r < 0x20 || r == 0x7f || !unicode.IsPrint(r):
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sortedCopy(vs []string) []string {
	out := append([]string(nil), vs...)
	sort.Strings(out)
	return out
}

func contains(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}
