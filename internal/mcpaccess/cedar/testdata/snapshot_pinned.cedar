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

@id("g-snap-any")
@effect("allow")
@hierarchy_level("0")
@ord("1")
@audit_class("normal")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-db"
)
when {
  ((resource in SuperbasedMCP::Server::"db" && ["describe", "query"].contains(resource.name)) || resource in SuperbasedMCP::Server::"docs")
};

@id("g-snap-approved")
@effect("allow")
@hierarchy_level("0")
@ord("2")
@audit_class("normal")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-db"
)
when {
  resource.name == "query" &&
  (resource in SuperbasedMCP::Server::"db" || resource in SuperbasedMCP::Server::"docs")
};

@id("g-snap-unapproved")
@effect("allow")
@hierarchy_level("0")
@ord("3")
@audit_class("normal")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-db"
)
when {
  false
};

@id("g-snap-pinned-server")
@effect("allow")
@hierarchy_level("0")
@ord("4")
@audit_class("normal")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-db"
)
when {
  (resource in SuperbasedMCP::Server::"db" && ["describe", "query"].contains(resource.name))
};

@id("g-snap-unpinned-server")
@effect("allow")
@hierarchy_level("0")
@ord("5")
@audit_class("normal")
permit (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-db"
)
when {
  resource in SuperbasedMCP::Server::"docs" &&
  resource.name == "search"
};

// --- Bundle.Notes (not part of the policy set) ---
// lint warn [unapproved_tool_name] grant g-snap-unapproved: tool "drop_table" is not in the approved snapshot of any member it can reach; the grant cannot match until a snapshot listing it is adopted (R9.8)
