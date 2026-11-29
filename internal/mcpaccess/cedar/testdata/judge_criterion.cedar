// Cedar policy set exported from the Agent Access grants
// (internal/mcpaccess/cedar); validate it against the export's schema.
// org "acme", policy_gen 41. No permit applies = denied (default deny).

@id("sbo:require:issuer_org_policy_gen")
forbid (
  principal,
  action,
  resource
)
unless {
  principal.issuer == "https://auth.acme.superbased.app" &&
  principal.org == "acme" &&
  principal.policy_gen >= 41
};

@id("sbo:require:audience:vs-gh")
forbid (
  principal,
  action,
  resource in SuperbasedMCP::VServer::"vs-gh"
)
unless {
  principal.audience == ["https://mcp-gw.acme.superbased.app/mcp/gh"]
};

@id("sbo:require:audience:vs-db")
forbid (
  principal,
  action,
  resource in SuperbasedMCP::VServer::"vs-db"
)
unless {
  principal.audience == ["https://mcp-gw.acme.superbased.app/mcp/db"]
};

@id("g-judge")
@effect("judge")
@hierarchy_level("0")
@ord("1")
@audit_class("normal")
@pdp_owned("judge")
@judge_criterion("refuse issues that mention \"credentials\"\nor tokens")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  resource.name == "create_issue" &&
  context.judge_verdict == "allow"
};

@id("g-judge:gate")
@gate_of("g-judge")
@effect("judge")
@hierarchy_level("0")
@ord("1")
@audit_class("normal")
@pdp_owned("judge")
@judge_criterion("refuse issues that mention \"credentials\"\nor tokens")
forbid (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  resource.name == "create_issue"
}
unless {
  context.judge_verdict == "allow"
};

// --- Bundle.Notes (not part of the policy set) ---
// grant "g-judge": effect judge has no Cedar equivalent; rendered as a permit gated on context.judge_verdict == "allow". The PDP owns the judge call (the grant's criterion, the org's judge) and fails closed on every judge error
// gate forbids: the PDP applies the gate (approval, judge verdict, argument predicates, session taints) of the ONE strongest matching grant; Cedar has no strongest match, so each gated grant also forbids a matching request whose gate does not hold. A lower-precedence allow cannot widen past it, and a weaker grant's failed gate can refuse a request the PDP admits (narrower, never wider)
