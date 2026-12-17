import { useMemo, useState } from "react";
import { Button, Callout, Modal, Pill, Skeleton } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { apiReason } from "@/lib/api";
import type { AssessRun } from "@/lib/secAssess";
import {
  API_CHECK_WORDS,
  API_STATE_WORDS,
  apiTokenWords,
  apiResultsPath,
  apiStateTone,
  apiTally,
  apiTallyLine,
  type ApiProbe,
  type ApiResult,
  type ApiResults,
} from "@/lib/secAssessApi";
import { fixKeyOf, fixRowOf } from "@/lib/secAssessFixes";
import { AssessReasonFix, type FixButtons } from "./AssessReasonFix";
import { SubHeading } from "./modelParts";

// AssessApiResults lists every check of one API access test run: what was checked,
// what it found, and what could not be checked and why, so a check that did not run
// never reads as one that passed. A finding carries its request pair, the attack and
// the control, with every credential value already hidden by the server; a row that
// found nothing can be opened to read the pair the check rested on. The words never
// say "secure" or "clear": a state that found nothing says there was no mistake in
// the answers that were recorded.

/** One header line of a stored request. */
function headerLines(h: ApiProbe["req_headers"]): string {
  return (h ?? []).map((x) => `${x.n}: ${x.v}`).join("\n");
}

/** ProbeCard is one stored request and its answer. */
function ProbeCard({ p, home }: { p: ApiProbe; home?: string }) {
  return (
    <div className="space-y-1 rounded-2 border border-line px-2.5 py-1.5 text-[11.5px]" data-testid="assess-api-probe">
      <div className="flex flex-wrap items-baseline gap-x-2">
        <Pill variant="neutral" case="none">
          {p.role}
        </Pill>
        <span className="font-mono text-fg-1 break-all">{`${p.method} ${p.path}`}</span>
        {p.account && <span className="text-fg-3">{`as ${p.account}, ${apiTokenWords(home)}`}</span>}
      </div>
      {p.note && <p className="m-0 text-fg-3">{p.note}</p>}
      <pre className="m-0 overflow-x-auto whitespace-pre-wrap break-all rounded-1 bg-bg-2 px-2 py-1 text-fg-2">{headerLines(p.req_headers) || "(no headers)"}</pre>
      {p.req_body_excerpt && <pre className="m-0 overflow-x-auto whitespace-pre-wrap break-all rounded-1 bg-bg-2 px-2 py-1 text-fg-2">{p.req_body_excerpt}</pre>}
      <p className="m-0 text-fg-2">{p.sent ? `Answer: ${p.status}, ${p.ms} ms` : `Not sent${p.error ? `: ${p.error}` : ""}`}</p>
      {p.sent && <pre className="m-0 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-1 bg-bg-2 px-2 py-1 text-fg-2">{p.body_excerpt || "(empty body)"}{p.body_truncated ? "\n(the rest of the body is not shown)" : ""}</pre>}
    </div>
  );
}

/** ResultRow is one check: its words and, opened, the requests it rested on. */
function ResultRow({ r, probes, home, open, onToggle, buttons }: { r: ApiResult; probes: Map<string, ApiProbe>; home?: string; open: boolean; onToggle: () => void; buttons: FixButtons }) {
  const mine = (r.probes ?? []).map((id) => probes.get(id)).filter((p): p is ApiProbe => p !== undefined);
  const canOpen = (r.probes ?? []).length > 0;
  return (
    <li className="space-y-1 rounded-2 border border-line px-2.5 py-1.5" data-testid="assess-api-result" data-state={r.state}>
      <div className="flex flex-wrap items-baseline gap-x-2">
        <Pill variant={apiStateTone(r.state)} case="none">
          {API_STATE_WORDS[r.state] ?? r.state}
        </Pill>
        <span className="font-mono text-[11.5px] text-fg-1 break-all">{r.op}</span>
        <span className="text-fg-3">{API_CHECK_WORDS[r.check] ?? r.check}</span>
      </div>
      <p className="m-0 text-fg-2">{r.words}</p>
      {r.note && (
        <p className="m-0 text-fg-3" data-testid="assess-api-result-note">
          {`Note: ${r.note}.`}
        </p>
      )}
      {(r.state === "not_checked" || r.state === "skipped") && r.code && fixRowOf(fixKeyOf("apires", r.code)) && <AssessReasonFix fix={fixKeyOf("apires", r.code)} buttons={buttons} />}
      {canOpen && (
        <Button size="sm" variant="ghost" onClick={onToggle} aria-expanded={open} data-testid="assess-api-result-open">
          {open ? "Hide the requests" : "Show the requests"}
        </Button>
      )}
      {open && (
        <div className="space-y-1.5">
          {mine.length > 0 ? mine.map((p) => <ProbeCard key={p.id} p={p} home={home} />) : <p className="m-0 text-fg-3">The requests of this row are being read.</p>}
        </div>
      )}
    </li>
  );
}

/** AssessApiResults is the modal over one run's checks. */
export function AssessApiResults({ run, onClose, onOpenPlan }: { run: AssessRun; onClose: () => void; onOpenPlan?: () => void }) {
  const [asked, setAsked] = useState<string[]>([]);
  const [openRows, setOpenRows] = useState<ReadonlySet<string>>(() => new Set());
  const state = useApi<ApiResults>(apiResultsPath(run.id, asked));
  const data = state.data;
  const probes = useMemo(() => new Map((data?.probes ?? []).map((p) => [p.id, p])), [data?.probes]);
  const results = data?.results ?? [];
  const tally = apiTally(results);
  // Found first, then what could not be checked, then the rest: the rows that need the person come first.
  const order = ["found", "not_checked", "skipped", "clear", "not_applicable"];
  const sorted = useMemo(() => [...results].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state)), [results]);

  // The buttons a reason may press here: close the list, or go back to the plan to change what the reason names.
  // The address and the accounts are fields of the plan, so their buttons open it too.
  const buttons: FixButtons = {
    close: { run: onClose },
    ...(onOpenPlan ? { open_plan: { run: onOpenPlan }, edit_base: { run: onOpenPlan }, focus_accounts: { run: onOpenPlan } } : {}),
  };
  const stopFix = data?.stop ? fixKeyOf("apires", `stop_${data.stop}`) : "";

  function toggle(r: ApiResult, key: string) {
    setOpenRows((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else {
        next.add(key);
        // A row that found nothing keeps its requests in the log: ask for them the first time the row is opened.
        const missing = (r.probes ?? []).filter((id) => !probes.has(id));
        if (missing.length > 0) setAsked((a) => Array.from(new Set([...a, ...missing])).slice(0, 24));
      }
      return next;
    });
  }

  return (
    <Modal open onClose={onClose} title="API access test: every check" subtitle={data?.base ? `${data.base} · ${data.spec ?? ""}` : undefined} width={760} bodyClassName="px-5 py-4" footer={<Button variant="ghost" onClick={onClose}>Close</Button>}>
      <div className="space-y-3 text-[12.5px]" data-testid="assess-api-results">
        {state.loading && !data && (
          <div className="space-y-2" role="status" aria-label="Reading the checks">
            <p className="m-0 text-fg-3">Reading the checks</p>
            <Skeleton className="h-10 w-full" />
          </div>
        )}
        {state.error && !data && (
          <p role="alert" className="m-0 text-danger">
            {`The checks could not be read: ${apiReason(state.error)}`}
          </p>
        )}
        {data && !data.ready && <Callout tone="info" title="The test has no results yet">The checks are listed here once the run has ended.</Callout>}
        {data?.ready && (
          <>
            <p className="m-0 text-fg-1" data-testid="assess-api-tally">
              {apiTallyLine(tally)}
            </p>
            {data.stop_words && <p className="m-0 text-fg-2">{data.stop_words}</p>}
            {stopFix !== "" && fixRowOf(stopFix) && <AssessReasonFix fix={stopFix} buttons={buttons} />}
            {typeof data.sent === "number" && <p className="m-0 text-fg-3">{`${data.sent} requests were sent.`}</p>}
            {data.log_state !== "" && data.log_state !== "ok" && (
              <Callout tone="warn" title="The request log could not be read in full">
                {`Some request pairs may be missing (${data.log_state}). A check whose requests are missing is still listed above with its words.`}
              </Callout>
            )}
            <SubHeading>Checks</SubHeading>
            <ul className="m-0 list-none space-y-2 p-0">
              {sorted.map((r) => {
                const key = `${r.op}|${r.check}`;
                return <ResultRow key={key} r={r} probes={probes} home={data?.token_home} open={openRows.has(key)} onToggle={() => toggle(r, key)} buttons={buttons} />;
              })}
            </ul>
            <p className="m-0 text-[11.5px] text-fg-3">
              A row that says there was no mistake in the recorded answers is not a statement that the API has none: it covers only the requests this run sent.
            </p>
          </>
        )}
      </div>
    </Modal>
  );
}
