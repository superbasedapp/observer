import { useState } from "react";
import { Button, Card, Input } from "@/components/primitives";
import { apiReason, fetchJSON } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { cloudJobPath, type CloudJob } from "@/lib/cliTwinsMisc";

// CloudJobLookupCard - Settings > Cloud Intelligence "Look up a hosted job":
// the web twin of `observer cloud job <id>` (T18.3). It reads one hosted
// enrichment job's status by its CLOUD job id (the id a sync reports as
// "cloud job <id>"), through the same consent-gated read the verb uses, so
// nothing is fetched without a live grant. A local outbox id (job_...) is
// refused: there is no mapping from it to the hosted job.

export function CloudJobLookupCard() {
  const [id, setId] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [job, setJob] = useState<CloudJob | null>(null);

  async function lookup() {
    const v = id.trim();
    if (!v) return;
    setBusy(true);
    setErr("");
    setJob(null);
    try {
      setJob(await fetchJSON<CloudJob>(cloudJobPath(v)));
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Look up a hosted job" sub="One enrichment job's status by its cloud job id (the id a sync reports as cloud job <id>).">
      <div className="space-y-2 text-[12px]">
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void lookup();
          }}
        >
          <div className="min-w-0 flex-1">
            <Input label="Cloud job id" value={id} onChange={(e) => setId(e.target.value)} mono />
          </div>
          <Button size="sm" variant="secondary" type="submit" loading={busy} disabled={!id.trim()}>
            Look up
          </Button>
        </form>
        {err && (
          <p role="alert" className="text-danger">
            {err}
          </p>
        )}
        {job && (
          <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-[11.5px]">
            <dt className="text-fg-3">Job</dt>
            <dd className="break-all font-mono text-fg-1">{job.id}</dd>
            <dt className="text-fg-3">State</dt>
            <dd className="text-fg-1">{job.state}</dd>
            {job.terminal_reason && (
              <>
                <dt className="text-fg-3">Ended because</dt>
                <dd className="text-fg-1">{job.terminal_reason}</dd>
              </>
            )}
            <dt className="text-fg-3">Feature</dt>
            <dd className="text-fg-1">{job.feature}</dd>
            <dt className="text-fg-3">Attempts</dt>
            <dd className="text-fg-1">{job.attempts}</dd>
            <dt className="text-fg-3">Created</dt>
            <dd className="text-fg-1">{fmtDateTime(job.created_at)}</dd>
            <dt className="text-fg-3">Updated</dt>
            <dd className="text-fg-1">{fmtDateTime(job.updated_at)}</dd>
          </dl>
        )}
      </div>
    </Card>
  );
}
