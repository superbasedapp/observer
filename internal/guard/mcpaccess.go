package guard

import (
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// Agent Access P4 W4d (doc3 §12.6): the node MCP-access seam.
//
// The compiled `tools.mcp_access` node decision table lives in the relay
// (internal/mcprelay/localpdp); guard never imports it. Like MCPPinLookup,
// the daemon composition injects ONE plain-result lookup, and guard stamps
// its answer onto every KindMCPCall event as an MCPFinding BEFORE the rule
// engine runs — so R-306 (server not approved) and R-307 (org grant denies)
// evaluate through the REAL engine, with [guard.rules] disable/overrides,
// approvals, mode and the org lock applying exactly like every other rule.
// Every channel that builds a KindMCPCall event gets the same answer: the
// hook PreToolUse seam (the one pre-execution channel — this is the hook
// deny), the watcher ingest path and the proxy's response inspection.
//
// Honesty rule: a lookup that has NO table loaded reports Known=false and
// stamps nothing — an ungoverned node is not a violation. Lookup failures
// must report Known=false too: fail toward "no finding", never toward a
// fabricated deny.

// MCPAccessVerdict is the plain result the injected lookup returns for one
// MCP call (server + bare tool name).
type MCPAccessVerdict struct {
	// Known is true when a compiled node table was consulted. false =
	// nothing loaded / lookup failed / relay disabled → no finding.
	Known bool
	// Allowed is true when the table's first matching row allows the call.
	Allowed bool
	// OrgDenied distinguishes an explicit org DENY (or an ask this channel
	// cannot honour) from a server the table does not know at all:
	// true → R-307, false (with Allowed=false) → R-306.
	OrgDenied bool
	// Reason is the bounded, content-free detail the verdict reason
	// carries (the matched grant id / "no row matched").
	Reason string
}

// MCPAccessLookup answers one (server, tool) pair. Must be cheap and
// non-blocking: it runs on the hook reply path.
type MCPAccessLookup func(server, tool string) MCPAccessVerdict

// MCPAccessCall is one MCP call as a boundary sees it (lane W2-MCPARGS,
// R-W2MA-2): the server and bare tool name plus, when the boundary has
// them, the tools/call arguments object and the coding session id.
type MCPAccessCall struct {
	Server    string
	Tool      string
	Arguments []byte
	SessionID string
}

// MCPAccessCallLookup answers one MCP call with its arguments and session.
// When wired it is consulted instead of MCPAccessLookup, so a grant with
// argument predicates or named session taints is evaluated rather than read
// as a deny for want of the inputs. Same contract as MCPAccessLookup: cheap,
// non-blocking, Known=false on any failure.
type MCPAccessCallLookup func(call MCPAccessCall) MCPAccessVerdict

// SetMCPAccessCallLookup wires (or, with nil, removes) the call lookup.
func (g *Guard) SetMCPAccessCallLookup(fn MCPAccessCallLookup) {
	if fn == nil {
		g.mcpAccessCall.Store(nil)
		return
	}
	g.mcpAccessCall.Store(&fn)
}

// SetMCPAccessLookup wires (or, with nil, removes) the node MCP-access
// lookup. Safe to call after construction and concurrently with
// evaluation: the daemon binds it once the relay's table holder exists,
// which may be after the guard was built.
func (g *Guard) SetMCPAccessLookup(fn MCPAccessLookup) {
	if fn == nil {
		g.mcpAccess.Store(nil)
		return
	}
	g.mcpAccess.Store(&fn)
}

// stampMCPAccess appends the R-306/R-307 finding to a KindMCPCall event
// when the lookup reports a non-allowed, known verdict. Every other kind
// and every inert/allow answer leaves the event untouched.
func (g *Guard) stampMCPAccess(ev *policy.Event) {
	if ev.Kind != policy.KindMCPCall {
		return
	}
	server := policy.MCPServerFromTarget(ev.Target)
	if server == "" {
		return
	}
	tool := policy.MCPToolFromTarget(ev.Target)
	var v MCPAccessVerdict
	if cp := g.mcpAccessCall.Load(); cp != nil && *cp != nil {
		v = (*cp)(MCPAccessCall{Server: server, Tool: tool, Arguments: ev.Raw, SessionID: ev.SessionID})
	} else if fnp := g.mcpAccess.Load(); fnp != nil && *fnp != nil {
		v = (*fnp)(server, tool)
	} else {
		return
	}
	if !v.Known || v.Allowed {
		return
	}
	kind := policy.MCPFindingUnapprovedServer
	if v.OrgDenied {
		kind = policy.MCPFindingOrgGrantDenied
	}
	ev.MCPFindings = append(ev.MCPFindings, policy.MCPFinding{
		Kind:   kind,
		Server: server,
		Client: ev.Tool,
		Detail: v.Reason,
	})
}
