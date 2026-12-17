import { useState } from "react";
import { Button, Pill } from "@/components/primitives";
import { ReasonFix } from "@/components/security/ReasonFix";
import { useApi } from "@/lib/useApi";
import { ApiError, apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import type { SecurityFinding, SecurityFindingDetail } from "@/lib/codeSecurity";
import {
  acceptNeededIssuer,
  checkableKind,
  checkableRule,
  issuerForRule,
  issuerOf,
  SECRET_CHECK_ACCEPT_PATH,
  SECRET_CHECK_PATH,
  SECRET_CHECK_RUN_PATH,
  SECRET_VERDICT_LABEL,
  SECRET_VERDICT_TONE,
  type SecretCheckResult,
  type SecretCheckState,
} from "@/lib/secretCheck";

// SecretCheckSection is a secret finding's "Check if this still works"
// (component security.secret-check, security gap closure plan lane S9): one
// request to the key's own issuer, started here by a person, after that
// issuer's own one-time accept that says what is sent and to whom. The dashboard never
// sees the value: the answer is still works, refused or could not tell,
// with its time. "Refused" never closes the finding; a person does.
//
// Working surface: calm register, zero delight elements.

const post = async <T,>(path: string, body: unknown): Promise<T> =>
  fetchJSON<T>(path, undefined, { method: "POST", headers: await localConfirmHeaders(), body: JSON.stringify(body) });

export function SecretCheckSection({
  finding,
  last,
  onChecked,
}: {
  finding: SecurityFinding;
  last: SecurityFindingDetail["secret_check"];
  onChecked: () => void;
}) {
  const state = useApi<SecretCheckState>(SECRET_CHECK_PATH, undefined, []);
  const [busy, setBusy] = useState(false);
  // The issuer whose accept is open: the finding's own, or for a generic
  // assignment the one its value turned out to belong to.
  const [accepting, setAccepting] = useState<string | null>(null);
  const [result, setResult] = useState<SecretCheckResult | null>(null);
  const [error, setError] = useState("");
  const s = state.data;
  if (!s || !checkableKind(s, finding.rule_id, finding.status)) return null;
  if (!checkableRule(s, finding.rule_id, finding.status)) {
    // Off here: the reason with its fix (a Turn on, or the organization's
    // setting and a request), never a dead end.
    if (!s.fix) return null;
    return (
      <section className="space-y-1.5" data-testid="code-security-secret-check">
        <h3 className="m-0 text-[11px] font-medium uppercase tracking-wide text-fg-3">Does it still work?</h3>
        <ReasonFix fix={s.fix} testid="code-security-secret-check-fix" handlers={{ changed: () => state.reload() }} />
      </section>
    );
  }
  // A typed rule names its issuer; a generic assignment does not until the
  // value is read (the check answers accept_required with the issuer).
  const issuer = issuerForRule(s, finding.rule_id);
  const acceptIssuer = accepting ? issuerOf(s, accepting) : undefined;

  async function run() {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const r = await post<SecretCheckResult>(SECRET_CHECK_RUN_PATH, { finding_id: finding.id });
      setResult(r);
      if (r.sent) onChecked();
    } catch (e) {
      const need = e instanceof ApiError ? acceptNeededIssuer(e.status, e.body) : undefined;
      if (need) setAccepting(need);
      else setError(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  async function acceptAndRun() {
    if (!accepting) return;
    setBusy(true);
    setError("");
    try {
      await post(SECRET_CHECK_ACCEPT_PATH, { issuer: accepting });
      setAccepting(null);
      state.reload();
    } catch (e) {
      setError(apiReason(e));
      setBusy(false);
      return;
    }
    await run();
  }

  const lastIssuer = last ? issuerOf(s, last.issuer) : undefined;
  const revoke = result?.verdict === "works" ? result.revoke_url : last?.verdict === "works" ? lastIssuer?.revoke_url : undefined;
  const revokeName = result?.issuer_name || lastIssuer?.name || "the issuer";
  return (
    <section className="space-y-1.5" data-testid="code-security-secret-check">
      <h3 className="m-0 text-[11px] font-medium uppercase tracking-wide text-fg-3">Does it still work?</h3>
      {last && !result && (
        <p className="m-0 flex flex-wrap items-center gap-1.5 text-fg-2" data-testid="code-security-secret-check-last">
          <Pill variant={SECRET_VERDICT_TONE[last.verdict] ?? "neutral"} case="none">
            {SECRET_VERDICT_LABEL[last.verdict] ?? last.verdict}
          </Pill>
          <span>
            {`${lastIssuer?.name ?? last.issuer} answered ${fmtRelative(last.checked_at)}.`}
          </span>
        </p>
      )}
      {result && (
        <div className="space-y-1" data-testid="code-security-secret-check-result">
          <p className="m-0 flex flex-wrap items-center gap-1.5">
            <Pill variant={SECRET_VERDICT_TONE[result.verdict] ?? "neutral"} case="none">
              {SECRET_VERDICT_LABEL[result.verdict] ?? result.verdict}
            </Pill>
            <span className="text-fg-3">{result.sent ? `asked ${result.issuer_name} ${fmtRelative(result.checked_at)}` : "nothing was sent"}</span>
          </p>
          <p className="m-0 text-fg-1">{result.words}</p>
        </div>
      )}
      {revoke && (
        <p className="m-0">
          <a href={revoke} target="_blank" rel="noreferrer noopener" className="text-accent underline" data-testid="code-security-secret-check-revoke">
            {`Revoke it on ${revokeName}'s own page`}
          </a>
        </p>
      )}
      {s.blocked ? (
        s.fix ? (
          <ReasonFix fix={s.fix} testid="code-security-secret-check-fix" />
        ) : (
          <p className="m-0 text-fg-3">{s.blocked}</p>
        )
      ) : acceptIssuer ? (
        <div className="space-y-2 rounded-2 border border-line-2 bg-bg-2 p-3" data-testid="code-security-secret-check-accept">
          <p className="m-0 whitespace-pre-wrap text-small text-fg-2">{acceptIssuer.accept_text}</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="primary" disabled={busy} onClick={acceptAndRun}>
              Accept and check
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setAccepting(null)}>
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <div>
          <Button
            size="sm"
            variant="secondary"
            disabled={busy}
            onClick={() => (issuer && !issuer.accepted ? setAccepting(issuer.id) : run())}
            data-testid="code-security-secret-check-run"
          >
            {busy ? `Asking ${issuer?.name ?? "the issuer"}...` : "Check if this still works"}
          </Button>
          <p className="m-0 mt-1 text-small text-fg-3">
            {issuer
              ? `Sends one request to ${issuer.name} and nobody else. The key is read from the file now and not kept.`
              : "Reads the key from the file now to see whose it is, then sends one request to that issuer and nobody else, after you accept it. The key is not kept."}
          </p>
        </div>
      )}
      {error && <p className="m-0 text-danger">{error}</p>}
    </section>
  );
}
