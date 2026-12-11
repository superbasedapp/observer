// telemetryNotice-internals.ts is the pure part of the usage telemetry
// notice in VS Code (v1.49.1 telemetry ruling, TEL-S1). Usage telemetry is on
// by default on a machine not signed in to SuperBased Cloud, but the daemon
// collects and sends nothing until a person has seen its one-time notice and
// that is recorded. When the daemon says the notice is pending, the extension
// shows it, and records it as shown once the person has acted on it (a
// button or closing it): a notification that was never seen records nothing.
// No vscode import here, so the flow is unit-tested with fakes.

/** TelemetryNoticeLite is the part of GET /api/telemetry/notice used here. */
export interface TelemetryNoticeLite {
  pending?: boolean;
  recorded?: boolean;
  rule?: string;
  text?: string;
}

/** The notification's buttons. */
export const TURN_OFF = 'Turn off';
export const OPEN_DASHBOARD = 'Open dashboard';
export const KEEP_ON = 'OK';

/** NoticeDeps are the daemon calls and the editor surfaces, injected. */
export interface NoticeDeps {
  /** GET /api/telemetry/notice; undefined from an older daemon (404). */
  fetchNotice(): Promise<TelemetryNoticeLite | undefined>;
  /** Shows the message; resolves with the button the person chose, or
   *  undefined when they closed it. */
  show(message: string, actions: string[]): Promise<string | undefined>;
  /** POST /api/telemetry/notice/shown {"via":"vscode"}. */
  recordShown(): Promise<boolean>;
  /** POST /api/telemetry/consent {"tier":"off"}. */
  turnOff(): Promise<boolean>;
  openDashboard(): void;
  log(line: string): void;
}

/** NoticeOutcome says what happened, for the output channel and tests. */
export type NoticeOutcome = 'not_pending' | 'recorded' | 'turned_off' | 'not_recorded';

/**
 * noticeMessage is the notice as one notification: the daemon's own text
 * with its line wrapping undone (paragraphs kept), so nothing is reworded
 * here.
 */
export function noticeMessage(text: string): string {
  return text
    .trim()
    .split(/\n\s*\n/)
    .map((p) => p.replace(/\s*\n\s*/g, ' ').trim())
    .filter((p) => p.length > 0)
    .join('\n\n');
}

/**
 * offerTelemetryNotice shows the pending notice once and records it. It
 * never records a notice the daemon did not say was pending, and records
 * only after the person acted on the notification.
 */
export async function offerTelemetryNotice(deps: NoticeDeps): Promise<NoticeOutcome> {
  let n: TelemetryNoticeLite | undefined;
  try {
    n = await deps.fetchNotice();
  } catch {
    n = undefined;
  }
  const text = (n?.text ?? '').trim();
  if (!n?.pending || text === '') return 'not_pending';
  const choice = await deps.show(noticeMessage(text), [TURN_OFF, OPEN_DASHBOARD, KEEP_ON]);
  const recorded = await deps.recordShown().catch(() => false);
  if (!recorded) {
    deps.log('Usage telemetry notice shown, but the daemon did not record it; it will be shown again.');
  }
  if (choice === TURN_OFF) {
    const off = await deps.turnOff().catch(() => false);
    deps.log(off ? 'Usage telemetry turned off.' : 'Usage telemetry could not be turned off here; run `observer telemetry consent off`.');
    return off ? 'turned_off' : recorded ? 'recorded' : 'not_recorded';
  }
  if (choice === OPEN_DASHBOARD) deps.openDashboard();
  return recorded ? 'recorded' : 'not_recorded';
}
