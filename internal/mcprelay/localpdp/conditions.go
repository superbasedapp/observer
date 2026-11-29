package localpdp

import (
	"encoding/json"
	"time"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
)

// conditions.go is the node half of lane W2-MCPARGS (gap row C2): the
// PDP-owned grant conditions the org PDP evaluates
// (internal/mcpgw/pdp/mcpargs.go), applied the same way here so a node-local
// server is held to the same grant. After a grant matches with allow / ask /
// judge, conditionTable is walked top-down; the first row that does not hold
// turns the effect into a deny. A judge grant that survives the table is
// denied fail closed: the node relay has no judge client
// (JudgeNotConfigured). A passing call carries its grant's result_scan rule
// on the Decision for the relay's result scan.

// TaintOrg is the org component of every node taint key: the node's taint
// store holds the sessions of its one enrolment, so the engine checks and
// the relay records under this same constant.
const TaintOrg = ""

// JudgeNotConfigured is the reason a judge-effect grant is denied on the
// node relay: there is no judge seam on the node (fail closed, D-38).
const JudgeNotConfigured = "judge_not_configured"

// conditionContext is what one conditionTable row reads.
type conditionContext struct {
	grant    mcpaccess.Grant
	args     json.RawMessage
	org      string
	taintKey string
	now      time.Time
	engine   *Engine
}

// condition is one row of the grant-condition table.
type condition struct {
	Name string
	Hold func(c conditionContext) (bool, string)
}

// conditionTable: the grant's argument predicates (mcpaccess.ArgsHold; a
// missing argument is false), then its named session taints.
var conditionTable = []condition{
	{Name: "args", Hold: holdArgs},
	{Name: "taint", Hold: holdTaints},
}

func holdArgs(c conditionContext) (bool, string) {
	return mcpaccess.ArgsHold(c.grant.Conditions.PDPArgs(), c.args)
}

// holdTaints refuses a call whose session carries one of the grant's named
// taints. A grant naming taints on a call with no session identity, or on
// an engine with no taint store, cannot prove the session clean and does
// not hold.
func holdTaints(c conditionContext) (bool, string) {
	want := c.grant.Conditions.PDPTaints()
	if len(want) == 0 {
		return true, ""
	}
	if c.engine == nil || c.engine.Taints == nil {
		return false, "taint state is not available on this evaluator"
	}
	if c.taintKey == "" {
		return false, "the call carries no session identity to check taints against"
	}
	if hit := c.engine.Taints.Match(c.org, c.taintKey, want, c.now); hit != "" {
		return false, "session carries taint " + hit
	}
	return true, ""
}

// grantOf finds a matched grant by id (the table's index, else its rows).
func grantOf(t *Table, id string) (mcpaccess.Grant, bool) {
	if g, ok := t.Grants[id]; ok {
		return g, true
	}
	for _, r := range t.Node.Rows {
		if r.Grant.ID == id {
			return r.Grant, true
		}
	}
	return mcpaccess.Grant{}, false
}

// applyConditions turns a matched allow / ask / judge into a deny when a
// condition row does not hold, and a judge into a deny (no judge on the
// node). It returns d unchanged for a deny or an unmatched call.
func (e *Engine) applyConditions(t *Table, d mcpaccess.Decision, req Request, p methodParams) mcpaccess.Decision {
	if d.Effect == mcpaccess.EffectDeny || d.MatchedGrant == "" {
		return d
	}
	g, ok := grantOf(t, d.MatchedGrant)
	if !ok {
		return d
	}
	c := conditionContext{grant: g, args: p.Arguments, org: TaintOrg, taintKey: req.TaintKey, now: e.now(), engine: e}
	for _, row := range conditionTable {
		if ok, why := row.Hold(c); !ok {
			return mcpaccess.Decision{Effect: mcpaccess.EffectDeny, MatchedGrant: d.MatchedGrant, EffectClass: d.EffectClass, Reason: "args predicate: " + row.Name + ": " + why}
		}
	}
	if d.Effect == mcpaccess.EffectJudge {
		return mcpaccess.Decision{
			Effect: mcpaccess.EffectDeny, MatchedGrant: d.MatchedGrant, EffectClass: d.EffectClass,
			Reason: JudgeNotConfigured + ": no judge is wired on the node relay (fail closed)",
		}
	}
	return d
}

// stampResultScan carries the matched grant's result-scan rule and the
// session taint key onto a passing tools/call decision.
func stampResultScan(base *Decision, t *Table, d mcpaccess.Decision, action mcpaccess.Action, taintKey string) {
	if d.Effect != mcpaccess.EffectAllow || action != mcpaccess.ActionCall || d.MatchedGrant == "" {
		return
	}
	g, ok := grantOf(t, d.MatchedGrant)
	if !ok || g.Conditions.PDPResultScan() == nil {
		return
	}
	rs := *g.Conditions.PDPResultScan()
	rs.Detectors = append([]string(nil), rs.Detectors...)
	base.ResultScan, base.TaintKey = &rs, taintKey
}

func (e *Engine) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now()
	}
	return time.Now()
}
