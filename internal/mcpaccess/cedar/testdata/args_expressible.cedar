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

@id("g-args")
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
  resource.name == "create_issue" &&
  (context.arguments.contains(SuperbasedMCP::Arg::"repo") && SuperbasedMCP::Arg::"repo" has str && SuperbasedMCP::Arg::"repo".str == "acme/web") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"priority") && SuperbasedMCP::Arg::"priority" has json && SuperbasedMCP::Arg::"priority".json == "2") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"draft") && SuperbasedMCP::Arg::"draft" has bool && SuperbasedMCP::Arg::"draft".bool == false) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"labels.0") && SuperbasedMCP::Arg::"labels.0" has json && SuperbasedMCP::Arg::"labels.0".json == "{\"color\":\"red\",\"name\":\"bug\"}") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"state") && SuperbasedMCP::Arg::"state" has str && ["open", "closed"].contains(SuperbasedMCP::Arg::"state".str)) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"kind") && SuperbasedMCP::Arg::"kind" has json && ["\"x\"", "7", "null"].contains(SuperbasedMCP::Arg::"kind".json)) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"title") && SuperbasedMCP::Arg::"title" has str && SuperbasedMCP::Arg::"title".str like "[\*] \"q\" \\ *") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"count") && SuperbasedMCP::Arg::"count" has num && SuperbasedMCP::Arg::"count".num >= 1 && SuperbasedMCP::Arg::"count".num <= 10) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"page") && SuperbasedMCP::Arg::"page" has num)
};

@id("g-args:gate")
@gate_of("g-args")
@effect("allow")
@hierarchy_level("0")
@ord("1")
@audit_class("normal")
forbid (
  principal is SuperbasedMCP::Principal,
  action == SuperbasedMCP::Action::"tools/call",
  resource is SuperbasedMCP::Tool in SuperbasedMCP::VServer::"vs-gh"
)
when {
  resource.name == "create_issue"
}
unless {
  (context.arguments.contains(SuperbasedMCP::Arg::"repo") && SuperbasedMCP::Arg::"repo" has str && SuperbasedMCP::Arg::"repo".str == "acme/web") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"priority") && SuperbasedMCP::Arg::"priority" has json && SuperbasedMCP::Arg::"priority".json == "2") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"draft") && SuperbasedMCP::Arg::"draft" has bool && SuperbasedMCP::Arg::"draft".bool == false) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"labels.0") && SuperbasedMCP::Arg::"labels.0" has json && SuperbasedMCP::Arg::"labels.0".json == "{\"color\":\"red\",\"name\":\"bug\"}") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"state") && SuperbasedMCP::Arg::"state" has str && ["open", "closed"].contains(SuperbasedMCP::Arg::"state".str)) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"kind") && SuperbasedMCP::Arg::"kind" has json && ["\"x\"", "7", "null"].contains(SuperbasedMCP::Arg::"kind".json)) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"title") && SuperbasedMCP::Arg::"title" has str && SuperbasedMCP::Arg::"title".str like "[\*] \"q\" \\ *") &&
  (context.arguments.contains(SuperbasedMCP::Arg::"count") && SuperbasedMCP::Arg::"count" has num && SuperbasedMCP::Arg::"count".num >= 1 && SuperbasedMCP::Arg::"count".num <= 10) &&
  (context.arguments.contains(SuperbasedMCP::Arg::"page") && SuperbasedMCP::Arg::"page" has num)
};

// --- Bundle.Notes (not part of the policy set) ---
// grant "g-args": args[7] ("count" range): Arg.num carries integral values with |value| <= 2^53 only; a non-integral or larger argument does not satisfy the policy (narrower than the PDP's float range)
// grant "g-args": args[8] ("page" range): Arg.num carries integral values with |value| <= 2^53 only; a non-integral or larger argument does not satisfy the policy (narrower than the PDP's float range)
// gate forbids: the PDP applies the gate (approval, judge verdict, argument predicates, session taints) of the ONE strongest matching grant; Cedar has no strongest match, so each gated grant also forbids a matching request whose gate does not hold. A lower-precedence allow cannot widen past it, and a weaker grant's failed gate can refuse a request the PDP admits (narrower, never wider)
