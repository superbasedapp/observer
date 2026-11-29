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

@id("g-team-allow")
@effect("allow")
@hierarchy_level("0")
@ord("1")
@audit_class("normal")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  (principal has team_ids && !principal.team_overflow && principal.team_ids.contains("team-payments")) &&
  resource.name == "create_issue"
};

@id("g-team-deny")
@effect("deny")
@hierarchy_level("0")
@ord("2")
@audit_class("normal")
forbid (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  (if principal has team_ids then (principal.team_overflow || principal.team_ids.contains("team-payments")) else true) &&
  resource.name == "delete_repo"
};
