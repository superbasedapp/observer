import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { Button, ChartShell, Input, Pill } from "@/components/primitives";
import { apiReason, fetchJSON } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import {
  ADMISSION_LINT_PATH,
  ADMISSION_SIMULATE_PATH,
  ADMISSION_VERIFY_PATH,
  type AdmissionLintReply,
  type AdmissionSimulateReply,
  type AdmissionVerifyReply,
} from "@/lib/cliTwinsEvalobs";

// AdmissionChecksCard - Policies > Guardrails: check the admission policy
// before relying on it. The web twins of `observer obs admission lint`,
// `simulate` and `verify` (T18.3). None of them changes anything: lint reads
// the policy, simulate replays captured requests without recording them, and
// verify pings the judge and checks the audit chain.

type Result =
  | { kind: "lint"; r: AdmissionLintReply }
  | { kind: "simulate"; r: AdmissionSimulateReply }
  | { kind: "verify"; r: AdmissionVerifyReply };

const STATUS_TONE = { PASS: "success", FAIL: "danger", WARN: "warn", SKIP: "neutral" } as const;

export function AdmissionChecksCard() {
  const [limit, setLimit] = useState("100");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [res, setRes] = useState<Result | null>(null);

  async function go(kind: Result["kind"]) {
    setBusy(kind);
    setErr("");
    try {
      if (kind === "lint") setRes({ kind, r: await fetchJSON<AdmissionLintReply>(ADMISSION_LINT_PATH) });
      if (kind === "simulate")
        setRes({ kind, r: await postTwin<AdmissionSimulateReply>(ADMISSION_SIMULATE_PATH, { limit: Number(limit) || 100 }) });
      if (kind === "verify") setRes({ kind, r: await postTwin<AdmissionVerifyReply>(ADMISSION_VERIFY_PATH, {}) });
    } catch (e) {
      setRes(null);
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <ChartShell title="Check the policy" icon={ShieldCheck} sub="Lint it, replay captured requests through it, or run the full self-check. Nothing is recorded.">
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <div className="flex flex-wrap items-end gap-2">
          <Button size="sm" variant="secondary" loading={busy === "lint"} disabled={!!busy} onClick={() => void go("lint")}>
            Lint
          </Button>
          <Input label="Requests to replay" type="number" min={1} max={5000} value={limit} onChange={(e) => setLimit(e.target.value)} className="w-32" />
          <Button size="sm" variant="secondary" loading={busy === "simulate"} disabled={!!busy} onClick={() => void go("simulate")}>
            Simulate
          </Button>
          <Button size="sm" variant="secondary" loading={busy === "verify"} disabled={!!busy} onClick={() => void go("verify")}>
            Verify
          </Button>
        </div>
        {err && (
          <p role="status" className="text-danger">
            {err}
          </p>
        )}
        {res && <ResultView res={res} />}
      </div>
    </ChartShell>
  );
}

function ResultView({ res }: { res: Result }) {
  if (res.kind === "lint") {
    const r = res.r;
    if (r.issues.length === 0) return <p role="status">Policy OK. No lint issues.</p>;
    return (
      <div role="status">
        <p>{r.fatal ? `${r.fatal_count} fatal issue(s). The policy will not load.` : "No fatal issues."}</p>
        <ul className="mt-1 list-disc pl-5 font-mono">
          {r.issues.map((i) => (
            <li key={i}>{i}</li>
          ))}
        </ul>
      </div>
    );
  }
  if (res.kind === "simulate") {
    const r = res.r;
    if (r.disabled) return <p role="status">Admission is not enabled.</p>;
    if (r.replayed === 0) return <p role="status">No captured requests to replay (prompt bodies must be kept under this machine's content settings).</p>;
    const d = r.decisions;
    return (
      <div role="status" className="space-y-1">
        <p>
          Replayed {r.replayed} request(s): {r.would_block} would be blocked (ask or deny). Judge calls: {r.judge_calls}.
        </p>
        <p className="text-fg-3">
          allow {d.allow ?? 0} · flag {d.flag ?? 0} · ask {d.ask ?? 0} · deny {d.deny ?? 0}
        </p>
        {Object.keys(r.per_criterion).length > 0 && (
          <p className="font-mono text-fg-3">
            {Object.entries(r.per_criterion)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([k, v]) => `${k}: ${v}`)
              .join(" · ")}
          </p>
        )}
      </div>
    );
  }
  const r = res.r;
  return (
    <div role="status" className="space-y-1">
      <p>
        Overall: <Pill variant={r.overall === "PASS" ? "success" : "danger"}>{r.overall}</Pill>
      </p>
      <ul className="space-y-0.5">
        {r.checks.map((c) => (
          <li key={c.check} className="flex flex-wrap items-center gap-2">
            <Pill variant={STATUS_TONE[c.status] ?? "neutral"}>{c.status}</Pill>
            <span className="font-medium text-fg-1">{c.check}</span>
            <span className="text-fg-3">{c.detail}</span>
          </li>
        ))}
      </ul>
      {r.fatal_lint.length > 0 && (
        <ul className="list-disc pl-5 font-mono">
          {r.fatal_lint.map((i) => (
            <li key={i}>{i}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
