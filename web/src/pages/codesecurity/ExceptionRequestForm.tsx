import { useState } from "react";
import { Button, Input, Select } from "@/components/primitives";
import { fetchJSON } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import { pushToast } from "@/components/Toast";
import { EXCEPTION_REQUEST_DRAFT_PATH, REQUESTS_PATH, twinError } from "@/lib/securityTwins";

// ExceptionRequestForm - the finding drawer's "Ask organization...", the web
// twin of `observer security exception request <finding> <why> --duration D`
// (T18.3): it reads the request the verb builds (a finding_exception naming
// the finding's wire handle and rule, nothing more about the finding) and
// sends it through the Requests page's POST /api/requests. An approver other
// than you decides it; a granted exception reaches this machine on its next
// sync. Only an enrolled machine can ask.
//
// Working surface: calm register, zero delight elements.

const DURATIONS = [
  { value: "8h", label: "8 hours" },
  { value: "24h", label: "1 day" },
  { value: "3d", label: "3 days" },
  { value: "7d", label: "7 days" },
  { value: "30d", label: "30 days" },
];

type SendReply = { request?: { id: number; duplicate?: boolean }; queued_id?: number; message?: string };

export function ExceptionRequestForm({ findingId, onDone, onCancel }: { findingId: string; onDone: () => void; onCancel: () => void }) {
  const [why, setWhy] = useState("");
  const [duration, setDuration] = useState("24h");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function send() {
    if (!why.trim()) {
      setErr("Say why you need it.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const draft = await fetchJSON<{ request: unknown }>(EXCEPTION_REQUEST_DRAFT_PATH, { finding: findingId, why: why.trim(), duration });
      const r = await postTwin<SendReply>(REQUESTS_PATH, { request: draft.request });
      if (r.queued_id) pushToast("The organization is unreachable: the request is queued");
      else if (r.request?.duplicate) pushToast(`You already have this request open (#${r.request.id})`, "success");
      else pushToast(`Request #${r.request?.id ?? ""} sent`, "success");
      onDone();
    } catch (e: unknown) {
      setErr(twinError(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="grid gap-2 rounded-2 border border-line-2 bg-bg-2 p-3" data-testid={`code-security-exception-request-${findingId}`}>
      <p className="m-0 text-small text-fg-3">
        Asks your organization to except this one finding for a while. Only the finding's reference and rule are sent.
      </p>
      <Input label="Why" value={why} onChange={(e) => setWhy(e.target.value)} placeholder="A false positive: the input is a constant" />
      <Select label="For" value={duration} onChange={(e) => setDuration(e.target.value)} options={DURATIONS} />
      <div className="flex gap-2">
        <Button size="sm" variant="primary" disabled={busy} loading={busy} onClick={() => void send()}>
          Send request
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
      </div>
      {err && <p className="m-0 text-danger">{err}</p>}
    </div>
  );
}
