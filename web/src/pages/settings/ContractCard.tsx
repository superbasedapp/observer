import { FileCheck } from "lucide-react";
import { ChartShell, Pill } from "@/components/primitives";
import { buildUrl } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { CONTRACT_PATH, type ContractReply } from "@/lib/cliTwinsEvalobs";

// ContractCard - Settings > MCP: the published stability contract, every MCP
// tool with its tier and the adapters' public capability rows. The web twin
// of `observer contract` (T18.3); the JSON link is the artifact
// `observer contract --json` prints. Renders nothing when the route is not
// served (the MCP server compiled out).

export function ContractCard() {
  const q = useApi<ContractReply>(CONTRACT_PATH);
  if (!q.data) return null;
  const c = q.data;
  const tiers = c.mcp.tools.reduce<Record<string, number>>((a, t) => ({ ...a, [t.tier]: (a[t.tier] ?? 0) + 1 }), {});
  return (
    <ChartShell
      title="Stability contract"
      icon={FileCheck}
      sub={`Version ${c.contract_version} · tools are named mcp__${c.mcp.server_name}__*`}
      right={
        <a href={buildUrl(CONTRACT_PATH)} download="observer-contract.json" className="text-[11px] text-accent hover:underline">
          JSON
        </a>
      }
    >
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <p>
          {c.mcp.tools.length} tools: {tiers.stable ?? 0} stable, {tiers.conditional ?? 0} conditional, {tiers.experimental ?? 0} experimental ·{" "}
          {c.adapters.length} adapters
        </p>
        <ul className="flex flex-wrap gap-1.5">
          {c.mcp.tools.map((t) => (
            <li key={t.name}>
              <Pill variant={t.tier === "stable" ? "success" : t.tier === "conditional" ? "info" : "warn"} case="none">
                {t.name}
                {t.config_gated ? " (config-gated)" : ""}
              </Pill>
            </li>
          ))}
        </ul>
      </div>
    </ChartShell>
  );
}
