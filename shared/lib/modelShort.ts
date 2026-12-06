// modelShort: the column-width model label (moved out of ./models so it has
// no imports and a node test can load it; ./models re-exports it).

// SELF_NAMESPACED_ROUTERS: routers whose own namespace holds models of their
// own, so their prefix IS part of the model name. OpenRouter's router models
// are "openrouter/free", "openrouter/auto": trimmed to "free" or "auto" they
// read as a price or a setting, not a model (v1.49.0 gaps lane, item 4). The
// same router in front of another vendor's id ("openrouter/anthropic/claude-x")
// still trims to that vendor's model.
export const SELF_NAMESPACED_ROUTERS: ReadonlySet<string> = new Set(["openrouter"]);

// shortModel — trim provider/vendor prefix that the proxy stores
// verbatim ("anthropic/claude-opus-4-7" → "claude-opus-4-7") so
// model strings fit common column widths. A router's own model
// (SELF_NAMESPACED_ROUTERS: "openrouter/free") keeps its full id.
export function shortModel(id: string | null | undefined): string {
  if (!id) return "";
  const parts = id.split("/");
  if (parts.length === 2 && SELF_NAMESPACED_ROUTERS.has(parts[0].toLowerCase()) && parts[1] !== "") return id;
  return parts[parts.length - 1];
}
