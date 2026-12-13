import { useEffect, useRef, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import { useApi } from "@/lib/useApi";
import { Icon } from "@/components/primitives";
import { Activity, X } from "lucide-react";
import { endpointHost } from "@/lib/telemetryApi";
import { telemetryPost } from "@/lib/telemetryWrite";

// TelemetryNoticeBanner — the one-time notice that usage telemetry is on
// (telemetry plan Step 5.7: the content-free baseline tier is on by default
// for every install, with a notice). Version 2 (Rahul, 2026-12-03) leads with
// what it gives the person: their machines and usage on the telemetry
// server's web page, linked across devices, to compare; then one plain line
// on what is and is never sent and how to turn it off. It reads GET
// /api/telemetry/notice (posture only) and shows while telemetry is active
// until dismissed. Dismissal persists per notice version in localStorage
// (`sb_telemetry_notice_v<N>`), so a changed notice shows once more.
//
// Version 3 (v1.49.1, TEL-S1): usage telemetry is on by default only on a
// machine that is not signed in to SuperBased Cloud, and nothing is collected
// or sent until the notice has been shown to the person and recorded. While
// the daemon says the notice is pending, the banner shows and, once the page
// is visible, records it as shown (POST /api/telemetry/notice/shown); the
// daemon starts telemetry after that.
//
// v1.49.2: the notice says what is sent and how to stop it, and promises no
// machines page or linking (F5): those depend on the telemetry server
// (cloud.superbased.app offers them once the v1.49.2 lane is on), so the
// Settings card asks the server and says so, and privacy policy version 5
// describes them. They do not change what is collected, so the notice stays
// version 4. Its "never sent" list is
// the terminal notice's (N2). `active` means this daemon really sends (F3),
// so a server pause hides the banner rather than calling it on. A refused
// endpoint override shows as a warning (NODE-F12). A consent recorded under
// an older notice waits for notice 4 too (review R2-M1), so the reason line
// follows `consented` and `signed_in`, not only the rule: a machine that runs
// on the person's own consent is never told it runs on the default.

export type Notice = {
  /** True only while this daemon really sends. */
  active: boolean;
  pending?: boolean;
  rule?: string;
  /** A recorded consent for the tier in force (the person turned it on). */
  consented?: boolean;
  /** With consented: this machine is signed in to SuperBased Cloud. */
  signed_in?: boolean;
  tier: string;
  endpoint: string;
  /** Non-empty when an endpoint override was refused: why, and what is used. */
  endpoint_warning?: string;
  version: number;
};

/** recordShown tells the daemon the person saw the notice (TEL-S1). */
export async function recordNoticeShown(post: typeof telemetryPost = telemetryPost): Promise<void> {
  await post("/api/telemetry/notice/shown", { via: "dashboard" });
}

/** shouldShow is the banner's rule: a pending notice always shows (it must be
 *  seen before telemetry starts); an active one shows until dismissed. */
export function shouldShow(n: Notice | null | undefined, dismissed: boolean): boolean {
  if (n == null) return false;
  if (n.pending) return true;
  return n.active && !dismissed;
}

/** noticeHeadline is the banner's first words: on, or waiting for this
 *  notice (again, when the person had turned it on before). */
export function noticeHeadline(n: Notice): string {
  if (n.active) return "Usage telemetry is on.";
  if (n.consented) return "Usage telemetry starts again once you have seen this notice.";
  return "Usage telemetry starts once you have seen this notice.";
}

/** noticeReason says why it is on: the person's own consent (signed in to
 *  SuperBased Cloud or not), or the default on a machine not signed in. */
export function noticeReason(n: Notice): string {
  if (n.consented || n.rule === "on_by_consent") {
    return n.signed_in
      ? "You turned it on. This machine is signed in to SuperBased Cloud; usage telemetry does not use that sign-in."
      : "You turned it on.";
  }
  return "It is on by default because this machine is not signed in to SuperBased Cloud; on a signed-in machine it waits for your consent.";
}

/** noticeDismissKey is the banner's dismissal key for a notice version: it
 *  follows the daemon's version, so a bumped notice (4 in v1.49.2) shows once
 *  more even where an older one was dismissed. */
export const noticeDismissKey = (v: number) => `sb_telemetry_notice_v${v}`;

function dismissedFor(v: number): boolean {
  try {
    return localStorage.getItem(noticeDismissKey(v)) === "1";
  } catch {
    return false;
  }
}

export function TelemetryNoticeBanner() {
  const notice = useApi<Notice>("/api/telemetry/notice");
  const [hidden, setHidden] = useState(false);
  const recorded = useRef(false);
  const n = notice.data;
  const pending = n?.pending === true;
  useEffect(() => {
    if (!pending || recorded.current) return;
    const record = () => {
      if (recorded.current || document.visibilityState !== "visible") return;
      recorded.current = true;
      void recordNoticeShown().catch(() => {
        // Not recorded: telemetry keeps waiting; the next load tries again.
        recorded.current = false;
      });
    };
    record();
    document.addEventListener("visibilitychange", record);
    return () => document.removeEventListener("visibilitychange", record);
  }, [pending]);
  if (hidden || !shouldShow(n, n != null && dismissedFor(n.version)) || n == null) return null;

  const dismiss = () => {
    try {
      localStorage.setItem(noticeDismissKey(n.version), "1");
    } catch {
      // ignore: worst case it shows again next load
    }
    setHidden(true);
  };
  return <TelemetryNoticeView notice={n} onDismiss={dismiss} />;
}

/** TelemetryNoticeView is the banner's text for one notice (no reads, no
 *  writes: the component test renders it with any notice). */
export function TelemetryNoticeView({ notice: n, onDismiss }: { notice: Notice; onDismiss: () => void }) {
  const host = endpointHost(n.endpoint);
  return (
    <section className="flex items-start gap-3 rounded-3 border border-line-2 bg-bg-2 px-4 py-2.5" data-testid="telemetry-notice">
      <Icon icon={Activity} size="sm" className="mt-0.5 shrink-0 text-accent" />
      <div className="min-w-0 flex-1 text-[12px] text-fg-2">
        <p>
          <span className="font-semibold text-fg-1">{noticeHeadline(n)}</span>{" "}
          This machine sends content-free counts, sizes and timings to <span className="font-medium">{host}</span> about
          every 15 minutes, under an install id made on this machine.
        </p>
        {n.endpoint_warning && (
          <p className="mt-1 text-warn" role="alert" data-testid="telemetry-notice-endpoint-warning">
            {n.endpoint_warning}
          </p>
        )}
        <p className="mt-1 text-fg-3">
          {n.tier === "deep"
            ? "At the Standard level it never sends prompt or output text, code, file contents, file paths, project names or commands. You chose Diagnostics, which may add shortened, scrubbed command lines; this version sends none yet."
            : "It never sends prompt or output text, code, file contents, file paths, project names or commands."}
        </p>
        <p className="mt-1 text-fg-3">
          {noticeReason(n)}{" "}
          Turn it off any time in Settings, Account, or with <span className="font-mono">observer telemetry consent off</span>.
        </p>
        <div className="mt-1.5 flex flex-wrap items-center gap-3">
          <RouterLink
            to="/settings?section=account#telemetry"
            onClick={onDismiss}
            className="text-[11.5px] font-medium text-accent hover:underline"
          >
            Settings, Account
          </RouterLink>
          <button type="button" onClick={onDismiss} className="text-[11.5px] text-fg-3 hover:text-fg-1">
            Got it
          </button>
        </div>
      </div>
      <button
        type="button"
        onClick={onDismiss}
        className="shrink-0 text-[11px] text-fg-4 hover:text-fg-2"
        aria-label="Dismiss"
      >
        <Icon icon={X} size="xs" />
      </button>
    </section>
  );
}
