import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Button, ConfirmButton, Pill } from "@/components/primitives";
import { HelpTooltip } from "@shared/primitives/HelpTooltip";
import { fetchJSON } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { postTwin } from "@/lib/cliTwins";
import { POLICY_FAMILIES_REPAIR_PATH, type PolicyRepairReply } from "@/lib/cliTwinsMisc";
import {
  CLASS_TEXT,
  OWNER_DISCLOSURE,
  PENDING_TEXT,
  STATE_VIEW,
  TEAM_TEXT,
  decidedByText,
  needsAttention,
  publishedText,
  remedyCommand,
  remedyConfig,
  resultLine,
  showOwnerDisclosure,
  showRemoveAutoAccepted,
  showTeamQuestion,
  sortRows,
  type PolicyFamiliesResponse,
  type PolicyFamilyRequest,
  type PolicyFamilyResult,
  type PolicyFamilyRow,
} from "@/lib/policyFamilies";

// PolicyFamiliesCard - Settings > Enrolment "Policy families", the dashboard
// twin of `observer org policy list|accept|decline|repair` (docs/policy-families.md).
//
// The organization publishes signed policy per family; this machine installs a
// family only when its [org_client.policy] lists accept it, and runs an
// enforce-mode policy only when enforcement is pre-authorized too. The card
// shows each family, whether it is published and how it stands here, and
// writes through the same daemon function the CLI runs (owner-local, with the
// confirm token the GET mints). Every word is from a closed vocabulary or
// this machine's own (its config path, its own record error).
//
// Declining is never refused by an organization's pin on this section
// (withdrawing consent is not pinnable); accepting can be.

const STATUS = "/api/enrolment/policy-families";
const DECIDE = "/api/enrolment/policy-families/decide";

export function PolicyFamiliesCard() {
  const res = useApi<PolicyFamiliesResponse>(STATUS);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<PolicyFamilyResult | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const data = res.data;
  if (res.error || !data) return null;
  const st = result?.status ?? data.status;
  if (st.class === "unenrolled") return null;
  const token = data.confirm_token;

  async function decide(key: string, req: PolicyFamilyRequest) {
    if (busy) return;
    setBusy(key);
    setErr(null);
    try {
      const out = await fetchJSON<PolicyFamilyResult>(DECIDE, undefined, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Observer-Confirm": token },
        body: JSON.stringify(req),
      });
      setResult(out);
      res.reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  // `observer org policy repair` (T18.3): set an unreadable record aside.
  async function repair() {
    if (busy) return;
    setBusy("repair");
    setErr(null);
    try {
      const out = await postTwin<PolicyRepairReply>(POLICY_FAMILIES_REPAIR_PATH, {});
      setNotice(out.moved_to ? `${out.note} Moved to ${out.moved_to}.` : out.note);
      res.reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const rows = sortRows(st.families);
  return (
    <section aria-label="Policy families" className="space-y-2 rounded-2 border border-line-1 bg-bg-2 px-3 py-2 text-[11.5px]">
      <div className="flex items-center gap-2">
        <ShieldCheck className="h-3.5 w-3.5 text-fg-3" aria-hidden />
        <span className="text-[10px] font-semibold uppercase tracking-[0.06em] text-fg-3">Policy families</span>
      </div>
      <p className="text-fg-2">{CLASS_TEXT[st.class]}</p>
      {st.record_error && (
        <p className="text-danger" role="alert">
          This machine's policy family record cannot be read, so nothing is accepted automatically and no decision can be
          recorded. Set it aside with the button below, or run <code className="font-mono text-[10.5px]">{st.repair_command}</code> (the declines it held
          must be made again). <span className="break-all text-fg-3">{st.record_error}</span>
        </p>
      )}
      {st.record_error && (
        <ConfirmButton
          size="sm"
          variant="secondary"
          loading={busy === "repair"}
          confirmLabel="Click again to set it aside"
          armedNote="Renames the unreadable record and starts a fresh one. Declines it held must be made again."
          onConfirm={() => void repair()}
        >
          Set the record aside
        </ConfirmButton>
      )}
      {st.class === "team" && <p className="text-fg-2">{TEAM_TEXT[st.team_choice ?? ""]}</p>}
      {st.class === "owner" && st.team_choice === "declined" && <p className="text-fg-2">{TEAM_TEXT.declined}</p>}
      {showOwnerDisclosure(st) && (
        <div className="space-y-1 rounded-2 border border-line-1 px-2 py-1.5" role="status">
          <p className="text-fg-1">{OWNER_DISCLOSURE}</p>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="primary" loading={busy === "owner-accept"}
              onClick={() => void decide("owner-accept", { action: "accept", published: true })}>
              Turn on automatic accept
            </Button>
            <Button size="sm" variant="secondary" loading={busy === "owner-decline"}
              onClick={() => void decide("owner-decline", { action: "decline", published: true })}>
              Keep deciding per family
            </Button>
          </div>
        </div>
      )}
      {showTeamQuestion(st) && (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="primary" loading={busy === "team-accept"}
            onClick={() => void decide("team-accept", { action: "accept", published: true })}>
            Accept every published family
          </Button>
          <Button size="sm" variant="secondary" loading={busy === "team-decline"}
            onClick={() => void decide("team-decline", { action: "decline", published: true })}>
            Accept none automatically
          </Button>
        </div>
      )}
      {showRemoveAutoAccepted(st) && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-fg-2">Accepted automatically and still accepted: {(st.auto_accepted ?? []).join(", ")}.</span>
          <Button size="sm" variant="secondary" loading={busy === "remove-auto"}
            onClick={() => void decide("remove-auto", { action: "decline", published: true, remove_auto_accepted: true })}>
            Remove them too
          </Button>
        </div>
      )}
      {!st.published_known && (
        <p className="text-fg-3">What your organization publishes is recorded by the running daemon at its next policy poll.</p>
      )}
      <ul className="divide-y divide-line-1">
        {rows.map((r) => (
          <FamilyRow key={r.family} r={r} busy={busy} onDecide={decide} />
        ))}
      </ul>
      {result && <p className="text-fg-1" role="status">{resultLine(result)}</p>}
      {notice && <p className="text-fg-1" role="status">{notice}</p>}
      {err && <p className="text-danger" role="alert">{err}</p>}
      <p className="text-fg-3">
        Lists live in <code className="break-all font-mono text-[10.5px]">{st.config_path}</code>. The same control on the command
        line is <code className="font-mono text-[10.5px]">observer org policy</code>.
      </p>
    </section>
  );
}

function FamilyRow({
  r,
  busy,
  onDecide,
}: {
  r: PolicyFamilyRow;
  busy: string | null;
  onDecide: (key: string, req: PolicyFamilyRequest) => Promise<void>;
}) {
  const view = STATE_VIEW[r.state];
  const pending = PENDING_TEXT[r.pending];
  const k = (a: string) => `${a}:${r.family}`;
  return (
    <li className="flex flex-wrap items-center gap-2 py-1.5">
      <code className="min-w-0 break-all font-mono text-[10.5px] text-fg-1">{r.family}</code>
      <span className="text-fg-3">{publishedText(r)}</span>
      <Pill variant={view.tone}>{view.text}</Pill>
      {pending && <span className="text-fg-3">{pending}</span>}
      <span className="text-fg-3">decided by {decidedByText(r.decided_by)}</span>
      <span className="ml-auto flex gap-1">
        {r.state !== "accepted_enforce" && (
          <Button size="sm" variant="secondary" loading={busy === k("enforce")}
            onClick={() => void onDecide(k("enforce"), { action: "accept", family: r.family, enforce: true })}>
            Accept with enforcement
          </Button>
        )}
        {r.state === "not_accepted" && (
          <Button size="sm" variant="ghost" loading={busy === k("accept")}
            onClick={() => void onDecide(k("accept"), { action: "accept", family: r.family })}>
            Accept, no enforce
          </Button>
        )}
        {r.state !== "declined" && (
          <Button size="sm" variant="ghost" loading={busy === k("decline")}
            onClick={() => void onDecide(k("decline"), { action: "decline", family: r.family })}>
            Decline
          </Button>
        )}
      </span>
      {needsAttention(r) && (
        <span className="basis-full text-fg-3">
          To run it: <code className="font-mono text-[10.5px]">{remedyCommand(r.family)}</code>, or add it to
          Observer's settings file by hand.
          <HelpTooltip technical subject={`accepting ${r.family} by hand`} content={`config.toml: ${remedyConfig(r)}`} className="ml-1 align-middle" />
        </span>
      )}
    </li>
  );
}
