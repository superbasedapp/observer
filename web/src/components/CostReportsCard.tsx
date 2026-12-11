import { useState } from "react";
import { Download, Mail, Share2 } from "lucide-react";
import { Button, ChartShell, ConfirmButton, CopyOnClick, SegmentedControl } from "@/components/primitives";
import { apiReason, fetchJSON } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import { DIGEST_SEND_PATH, REPORT_SHARE_PATH, type DigestSendReply, type ReportShareReply } from "@/lib/cliTwinsEvalobs";

// CostReportsCard - Cost > Statement: the last completed week or month as a
// shareable card, and the personal cost digest email. The web twins of
// `observer report share` (T18.3: the same card and Markdown, nothing leaves
// the machine) and `observer digest send` (Preview composes the email and
// sends nothing; Send emails it to the address in your config, only while
// email is turned on, the CLI's own rule).

type Period = "week" | "month";

export function CostReportsCard({ showShare }: { showShare: boolean }) {
  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2 print:hidden">
      {showShare && <ShareCard />}
      <DigestCard />
    </div>
  );
}

function ShareCard() {
  const [period, setPeriod] = useState<Period>("week");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [card, setCard] = useState<ReportShareReply | null>(null);

  async function load() {
    setBusy(true);
    setErr("");
    try {
      setCard(await fetchJSON<ReportShareReply>(REPORT_SHARE_PATH, { period }));
    } catch (e) {
      setCard(null);
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  const svgHref = card ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(card.svg)}` : "";
  return (
    <ChartShell
      title="Share card"
      icon={Share2}
      sub="Your spend for the last completed period as an image and Markdown. Totals only: no project names or paths."
      right={
        <SegmentedControl<Period>
          size="sm"
          value={period}
          onChange={(p) => {
            setPeriod(p);
            setCard(null);
          }}
          options={[
            { value: "week", label: "Week" },
            { value: "month", label: "Month" },
          ]}
        />
      }
    >
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <Button size="sm" variant="secondary" loading={busy} onClick={() => void load()}>
          Make card
        </Button>
        {err && (
          <p role="status" className="text-danger">
            {err}
          </p>
        )}
        {card && (
          <div className="space-y-2">
            <img src={svgHref} alt={`Spend card for ${card.period}`} className="w-full rounded-2 border border-line-2" />
            <div className="flex flex-wrap items-center gap-2">
              <a
                href={svgHref}
                download="observer-report.svg"
                className="inline-flex items-center gap-1.5 rounded-2 border border-line-2 bg-bg-2 px-2.5 py-1 text-[11px] font-medium text-fg-1 hover:border-line-3"
              >
                <Download size={12} aria-hidden />
                SVG
              </a>
              <CopyOnClick value={card.markdown}>Copy Markdown</CopyOnClick>
            </div>
          </div>
        )}
      </div>
    </ChartShell>
  );
}

function DigestCard() {
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [res, setRes] = useState<DigestSendReply | null>(null);

  async function go(dryRun: boolean) {
    setBusy(dryRun ? "preview" : "send");
    setErr("");
    try {
      setRes(await postTwin<DigestSendReply>(DIGEST_SEND_PATH, { dry_run: dryRun }));
    } catch (e) {
      setRes(null);
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <ChartShell title="Cost digest email" icon={Mail} sub="The digest for the last completed period. Preview first; Send emails it to the address in your config.">
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" loading={busy === "preview"} disabled={!!busy} onClick={() => void go(true)}>
            Preview
          </Button>
          <ConfirmButton
            size="sm"
            variant="secondary"
            iconLeft={Mail}
            loading={busy === "send"}
            disabled={!!busy}
            confirmLabel="Send email?"
            armedNote="Emails the digest now and marks this period as sent."
            onConfirm={() => void go(false)}
          >
            Send
          </ConfirmButton>
        </div>
        {err && (
          <p role="status" className="text-danger">
            {err}
          </p>
        )}
        {res && (
          <div role="status" className="space-y-1">
            <p>
              {res.sent ? "Sent" : "Preview"} · {res.period} · to {res.to.length ? res.to.join(", ") : "(no address set)"}
            </p>
            <p className="font-medium text-fg-1">{res.subject}</p>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-2 bg-bg-2 p-2 font-mono text-[10.5px]">{res.text}</pre>
          </div>
        )}
      </div>
    </ChartShell>
  );
}
