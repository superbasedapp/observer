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

@id("g-allow-all")
@effect("allow")
@hierarchy_level("0")
@ord("1")
@audit_class("normal")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
);

@id("g-ask-merge")
@effect("ask")
@hierarchy_level("0")
@ord("2")
@audit_class("normal")
@pdp_owned("approval")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  (principal has env && principal.env == "prod") &&
  resource.name == "merge_pr" &&
  context.approved == true
};

@id("g-ask-merge:gate")
@gate_of("g-ask-merge")
@effect("ask")
@hierarchy_level("0")
@ord("2")
@audit_class("normal")
@pdp_owned("approval")
forbid (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  (principal has env && principal.env == "prod") &&
  resource.name == "merge_pr"
}
unless {
  context.approved == true
};

// --- Bundle.Notes (not part of the policy set) ---
// grant "g-ask-merge": effect ask has no Cedar equivalent; rendered as a permit gated on context.approved == true. The PDP owns the approval (it parks the exact call and redeems the approved retry)
// gate forbids: the PDP applies the gate (approval, judge verdict, argument predicates, session taints) of the ONE strongest matching grant; Cedar has no strongest match, so each gated grant also forbids a matching request whose gate does not hold. A lower-precedence allow cannot widen past it, and a weaker grant's failed gate can refuse a request the PDP admits (narrower, never wider)
