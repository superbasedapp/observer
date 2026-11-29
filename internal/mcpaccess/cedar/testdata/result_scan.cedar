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

@id("g-scan")
@effect("allow")
@hierarchy_level("0")
@ord("1")
@audit_class("normal")
@result_scan("redact: secrets,pii.card")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  resource.name == "get_file"
};

// --- Bundle.Notes (not part of the policy set) ---
// grant "g-scan": result_scan (redact) acts on the call's result, not on the decision; it is an annotation only and the PDP runs it
