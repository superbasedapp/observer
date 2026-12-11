import { useState } from "react";
import { Ban, KeyRound } from "lucide-react";
import { Button, ConfirmButton, Input, OneTimeSecret, Pill, Table } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { fmtDateTime, fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";

// CloudSessionTokensCard - Settings > Connected tools > "Cloud session
// tokens": the web twin of `observer cloud-session token list|mint|revoke`
// (T18). A ship token lets ONE cloud environment send its sandbox capture and
// its OTLP telemetry to this node, and nothing else. The routes are the
// CLI's: GET /api/cloud-session/tokens (list), POST the same path {label,
// ttl_seconds} (mint; the secret comes back once), POST
// /api/cloud-session/tokens/{id}/revoke. Writes carry the local confirm token.

type ShipToken = {
  token_id: string;
  label: string;
  created_at: string;
  expires_at: string;
  revoked_at?: string;
  last_used_at?: string;
  use_count: number;
  status: string;
};

type ShipTokenList = {
  ship_tokens: ShipToken[];
  ingest_path: string;
  default_ttl_seconds: number;
  max_ttl_seconds: number;
};

type Minted = { token: string; ship_token: ShipToken; init_flag: string; note: string };

const TOKENS_PATH = "/api/cloud-session/tokens";

const STATUS_TONE: Record<string, "success" | "neutral" | "warn"> = { active: "success", expired: "neutral", revoked: "warn" };

export function CloudSessionTokensCard() {
  const res = useApi<ShipTokenList>(TOKENS_PATH);
  const [label, setLabel] = useState("");
  const [hours, setHours] = useState("");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [minted, setMinted] = useState<Minted | null>(null);
  const maxHours = Math.floor((res.data?.max_ttl_seconds ?? 0) / 3600);
  const defHours = Math.floor((res.data?.default_ttl_seconds ?? 0) / 3600);

  async function mint() {
    setBusy("mint");
    setErr("");
    try {
      const h = Number(hours);
      const out = await fetchJSON<Minted>(TOKENS_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify({ label: label.trim(), ttl_seconds: hours.trim() && h > 0 ? Math.round(h * 3600) : 0 }),
      });
      setMinted(out);
      setLabel("");
      setHours("");
      res.reload();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  async function revoke(id: string) {
    setBusy(id);
    setErr("");
    try {
      await fetchJSON(`/api/cloud-session/tokens/${encodeURIComponent(id)}/revoke`, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: "{}",
      });
      res.reload();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  const rows = res.data?.ship_tokens ?? [];
  return (
    <div id="cloud-session-tokens" className="mt-3 rounded-2 border border-line-2 bg-bg-3/40 px-3 py-3" data-testid="cloud-session-tokens-card">
      <div className="text-[12.5px] font-semibold text-fg-1">Cloud session tokens</div>
      <p className="mt-0.5 text-[11px] text-fg-3">
        One token per cloud environment. It lets that environment send its sandbox capture and telemetry to this machine, and
        nothing else. It expires on its own and can be revoked alone.
      </p>
      {minted && (
        <OneTimeSecret
          className="mt-2"
          value={minted.token}
          title={`Ship token for ${minted.ship_token.label}`}
          description={
            <>
              Store it as a secret of that cloud environment, never in the repository. Expires{" "}
              {fmtDateTime(minted.ship_token.expires_at)}. Setup flag: <code className="font-mono">{minted.init_flag}</code>
            </>
          }
          onDismiss={() => setMinted(null)}
        />
      )}
      <ChartState
        loading={res.loading && !res.data}
        error={res.error}
        denied={res.denied}
        deniedPermission={res.deniedPermission}
        onRetry={res.reload}
        empty={false}
        height={80}
      >
        {rows.length === 0 ? (
          <p className="mt-2 text-[11.5px] text-fg-3">No tokens yet.</p>
        ) : (
          <div className="mt-2">
            <Table
              minWidth={620}
              head={
                <tr>
                  <th className="pb-1.5 pr-3 font-semibold">Environment</th>
                  <th className="pb-1.5 pr-3 font-semibold">Status</th>
                  <th className="pb-1.5 pr-3 font-semibold">Expires</th>
                  <th className="pb-1.5 pr-3 font-semibold">Uses</th>
                  <th className="pb-1.5 font-semibold" />
                </tr>
              }
            >
              {rows.map((t) => (
                <tr key={t.token_id} className="border-t border-line-1 align-top text-[11.5px]">
                  <td className="py-1.5 pr-3">
                    <div className="text-fg-1">{t.label}</div>
                    <div className="font-mono text-[10.5px] text-fg-3">{t.token_id}</div>
                  </td>
                  <td className="py-1.5 pr-3">
                    <Pill variant={STATUS_TONE[t.status] ?? "neutral"}>{t.status}</Pill>
                  </td>
                  <td className="whitespace-nowrap py-1.5 pr-3 text-fg-2">{fmtDateTime(t.expires_at)}</td>
                  <td className="py-1.5 pr-3 font-mono text-fg-2">{fmtInt(t.use_count)}</td>
                  <td className="py-1.5 text-right">
                    {t.status === "active" && (
                      <ConfirmButton
                        size="sm"
                        variant="danger-outline"
                        iconLeft={Ban}
                        confirmLabel="Revoke?"
                        armedNote={`${t.label} stops reaching this machine at once.`}
                        loading={busy === t.token_id}
                        disabled={busy !== ""}
                        onConfirm={() => void revoke(t.token_id)}
                      >
                        Revoke
                      </ConfirmButton>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          </div>
        )}
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <Input
            label="Environment label"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="ci-main"
            className="w-48"
          />
          <Input
            label={`Lifetime in hours${defHours ? ` (default ${defHours}, at most ${maxHours})` : ""}`}
            value={hours}
            onChange={(e) => setHours(e.target.value)}
            inputMode="decimal"
            className="w-28"
          />
          <Button
            size="sm"
            variant="primary"
            iconLeft={KeyRound}
            loading={busy === "mint"}
            disabled={busy !== "" || label.trim() === ""}
            onClick={() => void mint()}
          >
            Mint token
          </Button>
        </div>
        {err && <p className="mt-2 text-[11.5px] text-danger">{err}</p>}
      </ChartState>
    </div>
  );
}
