package superbased

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
)

// The tool guard actions (ToolRule.Action, ToolDecision.Action).
const (
	// ToolAllow runs the tool.
	ToolAllow = "allow"
	// ToolBlock does not run it; the message goes to the model.
	ToolBlock = "block"
	// ToolSubstitute does not run it; the rule's result is the tool's result.
	ToolSubstitute = "substitute"
	// ToolDefer does not run it; ask the user.
	ToolDefer = "defer"
	// ToolRetry does not run it; ask the model to try again with the message.
	ToolRetry = "retry"
)

// ToolRetryLimitMessage is the message of a retry rule's call past its
// MaxRetries (the call is blocked).
const ToolRetryLimitMessage = "retry limit reached"

// ToolRule is one tool guard rule. Tool is a tool name or "*"; Args, when
// set, must each be in the call's arguments with an equal JSON value.
type ToolRule struct {
	Tool    string         `json:"tool"`
	Args    map[string]any `json:"args,omitempty"`
	Action  string         `json:"action"`
	Message string         `json:"message,omitempty"`
	// Result is the substitute action's result as JSON ("null" is a null
	// result; nil is no result, which a substitute rule must not have).
	Result json.RawMessage `json:"result,omitempty"`
	// MaxRetries is how many retries a retry rule allows per tool name
	// (nil: 1; a set value must be at least 1).
	MaxRetries *int `json:"max_retries,omitempty"`
}

// ToolDecision is a guard's decision on one call. Message is set for block,
// defer and retry; Result for substitute (decoded JSON).
type ToolDecision struct {
	Action  string `json:"action"`
	Message string `json:"message,omitempty"`
	Result  any    `json:"result,omitempty"`
}

type compiledRule struct {
	tool       string
	args       map[string]any // normalized JSON values
	action     string
	message    string
	result     any
	maxRetries int
}

// ToolGuard decides, per tool call, whether an agent runs the tool. Rules
// are walked top-down; the first match decides; no match is allow. It is
// safe for concurrent use.
type ToolGuard struct {
	rules   []compiledRule
	mu      sync.Mutex
	retries map[string]int
}

// normalizeJSON is v as encoding/json decodes it (numbers float64), so two
// values compare equal exactly when their JSON is equal.
func normalizeJSON(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	err = json.Unmarshal(raw, &out)
	return out, err
}

var toolActions = map[string]bool{ToolAllow: true, ToolBlock: true, ToolSubstitute: true, ToolDefer: true, ToolRetry: true}

// NewToolGuard compiles rules. A rule with an empty tool, an action outside
// the five, a substitute with no Result or a MaxRetries below 1 is a
// *RunProblemError (bad_rule).
func NewToolGuard(rules []ToolRule) (*ToolGuard, error) {
	g := &ToolGuard{retries: map[string]int{}}
	for i, r := range rules {
		bad := func(why string) error { return runProblem(RunProblemBadRule, "rule %d: %s", i, why) }
		switch {
		case r.Tool == "":
			return nil, bad("tool is empty (name a tool or *)")
		case !toolActions[r.Action]:
			return nil, bad(fmt.Sprintf("unknown action %q", r.Action))
		case r.Action == ToolSubstitute && r.Result == nil:
			return nil, bad("a substitute rule needs a result")
		case r.MaxRetries != nil && *r.MaxRetries < 1:
			return nil, bad("max_retries must be at least 1")
		}
		c := compiledRule{tool: r.Tool, action: r.Action, message: r.Message, maxRetries: 1}
		if r.MaxRetries != nil {
			c.maxRetries = *r.MaxRetries
		}
		if r.Result != nil {
			if err := json.Unmarshal(r.Result, &c.result); err != nil {
				return nil, bad("result is not JSON: " + err.Error())
			}
		}
		if r.Args != nil {
			c.args = map[string]any{}
			for k, v := range r.Args {
				n, err := normalizeJSON(v)
				if err != nil {
					return nil, bad(fmt.Sprintf("args %q is not JSON: %v", k, err))
				}
				c.args[k] = n
			}
		}
		g.rules = append(g.rules, c)
	}
	return g, nil
}

func (c compiledRule) matches(tool string, args map[string]any) bool {
	if c.tool != "*" && c.tool != tool {
		return false
	}
	for k, want := range c.args {
		v, ok := args[k]
		if !ok {
			return false
		}
		got, err := normalizeJSON(v)
		if err != nil || !reflect.DeepEqual(got, want) {
			return false
		}
	}
	return true
}

// Check is the guard's decision on a call of tool with args. A retry rule
// allows its MaxRetries retries per guard and tool name; past them the call
// is blocked with ToolRetryLimitMessage.
func (g *ToolGuard) Check(tool string, args map[string]any) ToolDecision {
	for _, r := range g.rules {
		if !r.matches(tool, args) {
			continue
		}
		switch r.action {
		case ToolAllow:
			return ToolDecision{Action: ToolAllow}
		case ToolSubstitute:
			return ToolDecision{Action: ToolSubstitute, Result: r.result}
		case ToolRetry:
			g.mu.Lock()
			g.retries[tool]++
			n := g.retries[tool]
			g.mu.Unlock()
			if n > r.maxRetries {
				return ToolDecision{Action: ToolBlock, Message: ToolRetryLimitMessage}
			}
		}
		return ToolDecision{Action: r.action, Message: r.message}
	}
	return ToolDecision{Action: ToolAllow}
}

// ToolBlockedError is a guard blocking a tool call: hand Message to the
// model as the tool's result.
type ToolBlockedError struct{ Tool, Message string }

// Error names the tool and the message.
func (e *ToolBlockedError) Error() string {
	return fmt.Sprintf("superbased: tool %s blocked: %s", e.Tool, e.Message)
}

// ToolDeferredError is a guard deferring a tool call to the user: ask them,
// then run the tool (or not) yourself.
type ToolDeferredError struct{ Tool, Message string }

// Error names the tool and the message.
func (e *ToolDeferredError) Error() string {
	return fmt.Sprintf("superbased: tool %s needs the user's go-ahead: %s", e.Tool, e.Message)
}

// ToolRetryError is a guard asking the model to try the call again: hand
// Message to the model.
type ToolRetryError struct{ Tool, Message string }

// Error names the tool and the message.
func (e *ToolRetryError) Error() string {
	return fmt.Sprintf("superbased: tool %s: try again: %s", e.Tool, e.Message)
}

// Run checks the call and acts on the decision: allow calls fn and returns
// its result; substitute returns the rule's result without calling fn;
// block, defer and retry return a *ToolBlockedError, *ToolDeferredError or
// *ToolRetryError carrying the message.
func (g *ToolGuard) Run(tool string, args map[string]any, fn func() (any, error)) (any, error) {
	d := g.Check(tool, args)
	switch d.Action {
	case ToolAllow:
		return fn()
	case ToolSubstitute:
		return d.Result, nil
	case ToolDefer:
		return nil, &ToolDeferredError{Tool: tool, Message: d.Message}
	case ToolRetry:
		return nil, &ToolRetryError{Tool: tool, Message: d.Message}
	}
	return nil, &ToolBlockedError{Tool: tool, Message: d.Message}
}
