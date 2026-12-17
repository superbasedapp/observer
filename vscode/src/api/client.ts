// Typed HTTP client for the observer dashboard's /api/* surface.
//
// Pure Node (no vscode dependency) so unit tests can exercise it
// directly. Uses the global `fetch` (Node >= 18 — VS Code 1.90+ ships
// Node 20).

import { randomBytes } from 'node:crypto';

import type { AppsStatusLite, EnableReportLite } from '../apps-internals';
import type { ComponentsStateLite } from '../components-internals';
import type { SecurityEditorResponse } from '../security-internals';
import type {
  CacheStatusResponse,
  CostResponse,
  DiscoverResponse,
  FileStateResponse,
  HeadlineResponse,
  HealthResponse,
  MessagesSummaryResponse,
  SessionsResponse,
  WatcherHealthResponse,
} from './types';
import type { TelemetryNoticeLite } from '../telemetryNotice-internals';

/**
 * EditorChangeRequest is the body of POST /api/loc/editor-change.
 *
 * COUNTS ONLY. There is deliberately no field on this type that can
 * carry file text, a line, or an excerpt: the daemon receives how many
 * lines changed and in which buckets, never what they said.
 */
export interface EditorChangeRequest {
  /** Workspace-relative path, forward slashes. The daemon hashes it. */
  path: string;
  /** Absolute path of the workspace folder, so the daemon can resolve the project. */
  workspace_root: string;
  /** Normalized language id from the shared classifier tables. */
  language: string;
  /** Coarse category (code / docs / config). */
  category: string;
  /** Lines the human changed between the last clean snapshot and the save. */
  human: LocStats;
  /** Lines a will-save participant (formatter) changed during the save. */
  system: LocStats;
  human_confidence: string;
  system_confidence: string;
  /** RFC3339 with milliseconds, the EDITOR's clock. */
  saved_at: string;
  /** loc.Version the counts were produced with. */
  classifier_version: number;
  /**
   * possible_agent says the buffer changed in a shape typing does not
   * produce while the document was dirty — an in-editor agent
   * (Copilot Chat agent mode, Cline/Kilo, Cursor) applying a
   * WorkspaceEdit. The daemon books such a save as `unknown` rather than
   * as the developer's own lines. Still counts only: it is a boolean.
   */
  possible_agent: boolean;
}

/** LocStats is the line-count bucket set (mirrors internal/loc.Stats). */
export interface LocStats {
  added_code: number;
  modified_code: number;
  deleted_code: number;
  added_comment: number;
  deleted_comment: number;
  whitespace: number;
  blank: number;
  unknown: number;
}

/**
 * LocEndpointMissingError is thrown when the daemon answers 404 —
 * an older daemon that predates /api/loc/editor-change. The caller
 * stops posting for the rest of the session rather than retrying on
 * every save.
 */
export class LocEndpointMissingError extends Error {
  constructor() {
    super('daemon has no /api/loc/editor-change endpoint');
    this.name = 'LocEndpointMissingError';
  }
}

/**
 * NoDashboardError is thrown, before any request is sent, when the
 * daemon serves no dashboard (headless plan phase 0): the dashboard port
 * then has nothing of ours behind it, so nothing is sent there.
 */
export class NoDashboardError extends Error {
  constructor() {
    super('the running SuperBased daemon serves no dashboard');
    this.name = 'NoDashboardError';
  }
}

/**
 * DASHBOARD_TOKEN_HEADER carries the per-install dashboard client token
 * (security ledger PSA-1; internal/dashauth.HeaderName). The daemon requires
 * it on a write from a non-browser client only while the operator turned on
 * [dashboard].require_client_token, and ignores it otherwise.
 */
export const DASHBOARD_TOKEN_HEADER = 'X-Observer-Dashboard-Token';

/**
 * DashboardTokenSource is where the client finds the dashboard client
 * token: get() returns '' when there is none (the daemon's token file is
 * absent, the normal case while the switch is off), invalidate() drops a
 * cached value the daemon refused so the next get() re-reads the file.
 */
export interface DashboardTokenSource {
  get(): string;
  invalidate(): void;
}

export interface ClientOptions {
  dashboardPort: number;
  host?: string; // defaults to 127.0.0.1
  fetchImpl?: typeof fetch;
  signalTimeoutMs?: number; // per-request timeout; default 5_000
  /**
   * dashboardServed is asked before every request; false refuses it with
   * NoDashboardError. Absent means the dashboard is assumed served.
   */
  dashboardServed?: () => boolean;
  /** The dashboard client token, sent on every write when present. */
  dashboardToken?: DashboardTokenSource;
}

/** The AI Apps enable waits for the receiver's bind (30 s) plus margin. */
export const APPS_ENABLE_TIMEOUT_MS = 45_000;

export class Client {
  readonly host: string;
  readonly port: number;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly dashboardServed: () => boolean;
  private readonly dashboardToken?: DashboardTokenSource;

  constructor(opts: ClientOptions) {
    this.host = opts.host ?? '127.0.0.1';
    this.port = opts.dashboardPort;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.signalTimeoutMs ?? 5_000;
    this.dashboardServed = opts.dashboardServed ?? (() => true);
    this.dashboardToken = opts.dashboardToken;
  }

  /** servesDashboard: whether a dashboard answers on this client's port. */
  servesDashboard(): boolean {
    return this.dashboardServed();
  }

  url(pathAndQuery: string): string {
    const suffix = pathAndQuery.startsWith('/') ? pathAndQuery : `/${pathAndQuery}`;
    return `http://${this.host}:${this.port}${suffix}`;
  }

  async headline(days = 1): Promise<HeadlineResponse> {
    return this.get<HeadlineResponse>(`/api/analysis/headline?days=${days}`);
  }

  async sessions(limit = 20): Promise<SessionsResponse> {
    return this.get<SessionsResponse>(`/api/sessions?limit=${limit}`);
  }

  async discover(): Promise<DiscoverResponse> {
    return this.get<DiscoverResponse>(`/api/discover`);
  }

  async cost(days = 7, groupBy = 'model'): Promise<CostResponse> {
    return this.get<CostResponse>(
      `/api/cost?days=${days}&group-by=${encodeURIComponent(groupBy)}`,
    );
  }

  async cacheStatus(sessionId?: string): Promise<CacheStatusResponse> {
    const q = sessionId ? `?session=${encodeURIComponent(sessionId)}` : '';
    return this.get<CacheStatusResponse>(`/api/cache/status${q}`);
  }

  /** GET /api/components/state: which catalog components are active here (T-670). */
  async componentsState(): Promise<ComponentsStateLite> {
    return this.get<ComponentsStateLite>(`/api/components/state`);
  }

  /** GET /api/security/editor: the open code security findings of a folder's project (lane sec-c3). */
  async securityEditor(folder: string): Promise<SecurityEditorResponse> {
    return this.get<SecurityEditorResponse>(`/api/security/editor?root=${encodeURIComponent(folder)}`);
  }

  async fileState(absolutePath: string): Promise<FileStateResponse> {
    return this.get<FileStateResponse>(
      `/api/file/state?path=${encodeURIComponent(absolutePath)}`,
    );
  }

  async watcherHealth(): Promise<WatcherHealthResponse> {
    return this.get<WatcherHealthResponse>(`/api/health/watcher`);
  }

  async health(): Promise<HealthResponse> {
    // The Go server doesn't expose a dedicated /api/health right now,
    // but a fast HEAD on /api/analysis/headline works as a liveness
    // probe (returns 200 even if the analysis window is empty).
    const res = await this.fetchWithTimeout(this.url('/api/analysis/headline?days=1'), {
      method: 'GET',
    });
    return { ok: res.ok, status: res.status };
  }

  /**
   * postEditorChange reports one save's line counts to the local
   * daemon. It is the ONLY non-GET call this client makes.
   *
   * Wire notes, all load-bearing:
   *
   *  - No `Origin` header. The daemon's browserGuard admits Origin-less
   *    loopback POSTs precisely so a non-browser client can reach this
   *    endpoint; a browser page cannot suppress its own Origin. Node's
   *    fetch sends none unless asked, so this is a "do not add one"
   *    rule rather than a header to set.
   *  - `X-Observer-Token` only when a token is configured. A daemon on
   *    a loopback bind accepts an Origin-less POST without one.
   *  - 2xx (including 204) is success.
   *  - 404 throws LocEndpointMissingError so the caller can stop
   *    posting for the session instead of failing on every save.
   *  - Every other failure throws a plain Error. Callers log it to the
   *    output channel and move on: a daemon that is not running must
   *    never produce a toast on every Ctrl+S. There is no retry — a
   *    save is a discrete event and a stale re-post would double-count.
   */
  async postEditorChange(body: EditorChangeRequest, token?: string): Promise<void> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (token) {
      headers['X-Observer-Token'] = token;
    }
    const res = await this.fetchWithTimeout(this.url('/api/loc/editor-change'), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
    if (res.status === 404) {
      throw new LocEndpointMissingError();
    }
    if (!res.ok) {
      throw new Error(
        `SuperBased API /api/loc/editor-change → HTTP ${res.status} ${res.statusText}`,
      );
    }
  }

  /**
   * postExtensionVersion tells the daemon which version of THIS extension is
   * running, so the org's fleet board can show editor/daemon skew (enterprise
   * update management, ruling R6).
   *
   * The daemon cannot discover this on its own - the extension is a separate
   * process on its own release channel - so a node reports an extension
   * version only when one is running and has said so. A node with no extension
   * reports nothing, never "0".
   *
   * Deliberately BEST-EFFORT and silent on failure. This is telemetry about
   * the editor, not a feature the user asked for: an older daemon answers 404
   * or 501, an unenrolled node has nowhere to send it, and neither is worth a
   * toast or a retry loop. It returns whether the report landed so the caller
   * can log one line and stop.
   */
  async postExtensionVersion(version: string): Promise<boolean> {
    try {
      const res = await this.fetchWithTimeout(this.url('/api/update/extension-version'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ version }),
      });
      return res.ok;
    } catch {
      return false;
    }
  }

  /**
   * telemetryNotice is GET /api/telemetry/notice: whether the one-time usage
   * telemetry notice is waiting to be shown (TEL-S1). Undefined from a daemon
   * without the route (404) or on any failure.
   */
  async telemetryNotice(): Promise<TelemetryNoticeLite | undefined> {
    try {
      const res = await this.fetchWithTimeout(this.url('/api/telemetry/notice'), { method: 'GET' });
      return res.ok ? ((await res.json()) as TelemetryNoticeLite) : undefined;
    } catch {
      return undefined;
    }
  }

  /** recordTelemetryNoticeShown is POST /api/telemetry/notice/shown: the
   *  person saw the notice in VS Code. Returns whether it was recorded. */
  async recordTelemetryNoticeShown(): Promise<boolean> {
    return this.postTelemetry('/api/telemetry/notice/shown', { via: 'vscode' });
  }

  /** telemetryConsentOff is POST /api/telemetry/consent {"tier":"off"}, the
   *  notice's "Turn off". Returns whether the daemon took it. */
  async telemetryConsentOff(): Promise<boolean> {
    return this.postTelemetry('/api/telemetry/consent', { tier: 'off' });
  }

  /**
   * postTelemetry posts to a telemetry card route with the dashboard's
   * double-submit confirm token, which every telemetry write checks (TEL-S7):
   * the same fresh token in the X-Observer-Confirm header and the
   * sb_remote_confirm cookie, as the CLI's dashboard client sends it. The
   * daemon compares the two; it issues nothing to check against.
   */
  private async postTelemetry(path: string, body: unknown): Promise<boolean> {
    const token = randomBytes(32).toString('hex');
    try {
      const res = await this.fetchWithTimeout(this.url(path), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Observer-Confirm': token,
          Cookie: `sb_remote_confirm=${token}`,
        },
        body: JSON.stringify(body),
      });
      return res.ok;
    } catch {
      return false;
    }
  }

  /** GET /api/messages/summary: unread counts and the newest admin message
   *  (admin and developer messaging, T-854). */
  async messagesSummary(): Promise<MessagesSummaryResponse> {
    return this.get<MessagesSummaryResponse>(`/api/messages/summary`);
  }

  /**
   * ackMessage acknowledges one admin message (POST /api/messages/{id}/ack).
   *
   * The route is an owner-local write guarded by the dashboard's
   * double-submit confirm token: the request must carry the same token in
   * the X-Observer-Confirm header and the sb_remote_confirm cookie. This
   * client is not a browser, so it does what the dashboard does in two
   * explicit steps: a GET of /api/messages mints the token (its body echoes
   * it), then the POST sends it back in both places. Like postEditorChange,
   * it sends no Origin header, which the daemon's loopback guard admits.
   * Throws on any failure; the caller falls back to opening the thread.
   */
  async ackMessage(messageId: number): Promise<void> {
    if (!Number.isInteger(messageId) || messageId <= 0) {
      throw new Error(`invalid message id ${messageId}`);
    }
    const minted = await this.get<{ confirm_token?: string }>(`/api/messages?status=open`);
    const token = (minted.confirm_token ?? '').trim();
    if (!token) throw new Error('SuperBased API /api/messages returned no confirm token');
    const res = await this.fetchWithTimeout(this.url(`/api/messages/${messageId}/ack`), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Observer-Confirm': token,
        Cookie: `sb_remote_confirm=${token}`,
      },
      body: '{}',
    });
    if (!res.ok) {
      throw new Error(`SuperBased API /api/messages/${messageId}/ack → HTTP ${res.status} ${res.statusText}`);
    }
  }

  /**
   * appsStatus is GET /api/apps/status (lane POLISH-F2): the AI Apps block
   * plus the confirm token the enable echoes. Returns the HTTP status and
   * the parsed body (undefined when it is not JSON), so the caller tells an
   * older daemon (404) or a process without the seam (501) apart.
   */
  async appsStatus(): Promise<[number, AppsStatusLite | undefined]> {
    const res = await this.fetchWithTimeout(this.url('/api/apps/status'), { method: 'GET' });
    return [res.status, res.ok ? ((await res.json()) as AppsStatusLite) : undefined];
  }

  /**
   * appsEnable is POST /api/apps/enable, the daemon's ONE AI Apps enable
   * seam (the dashboard button and `observer apps on` call it too), with
   * the double-submit confirm token. The seam waits for the OTLP receiver
   * to bind (up to 30 s), so it gets a longer timeout than other calls.
   */
  async appsEnable(token: string): Promise<[number, EnableReportLite | undefined]> {
    const res = await this.fetchWithTimeout(
      this.url('/api/apps/enable'),
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Observer-Confirm': token,
          Cookie: `sb_remote_confirm=${token}`,
        },
        body: JSON.stringify({ source: 'vscode' }),
      },
      APPS_ENABLE_TIMEOUT_MS,
    );
    let body: EnableReportLite | undefined;
    try {
      body = (await res.json()) as EnableReportLite;
    } catch {
      body = undefined;
    }
    return [res.status, body];
  }

  private async get<T>(pathAndQuery: string): Promise<T> {
    const res = await this.fetchWithTimeout(this.url(pathAndQuery), { method: 'GET' });
    if (!res.ok) {
      throw new Error(`SuperBased API ${pathAndQuery} → HTTP ${res.status} ${res.statusText}`);
    }
    return (await res.json()) as T;
  }

  private async fetchWithTimeout(input: string, init: RequestInit, timeoutMs?: number): Promise<Response> {
    if (!this.dashboardServed()) throw new NoDashboardError();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs ?? this.timeoutMs);
    const token = isWrite(init.method) ? (this.dashboardToken?.get() ?? '') : '';
    const sent = token ? withHeader(init, DASHBOARD_TOKEN_HEADER, token) : init;
    try {
      const res = await this.fetchImpl(input, { ...sent, signal: controller.signal });
      if (token && res.status === 401) {
        // The daemon refused the token (it was recreated, say): re-read the
        // file next time rather than resend a stale value.
        this.dashboardToken?.invalidate();
      }
      return res;
    } finally {
      clearTimeout(timer);
    }
  }
}

/** isWrite: a method the daemon judges as a write (anything but GET/HEAD). */
function isWrite(method: string | undefined): boolean {
  const m = (method ?? 'GET').toUpperCase();
  return m !== 'GET' && m !== 'HEAD';
}

/**
 * withHeader returns init with one header set, whatever shape its headers
 * take (a Headers object, an array of pairs or a plain record).
 */
export function withHeader(init: RequestInit, name: string, value: string): RequestInit {
  const h = init.headers;
  if (h instanceof Headers) {
    const copy = new Headers(h);
    copy.set(name, value);
    return { ...init, headers: copy };
  }
  if (Array.isArray(h)) {
    return { ...init, headers: [...h.filter(([k]) => k.toLowerCase() !== name.toLowerCase()), [name, value]] };
  }
  return { ...init, headers: { ...(h ?? {}), [name]: value } };
}

export interface BackoffOptions {
  // Fixed retry sequence in ms — first index is the delay BEFORE the
  // second attempt (the first attempt is immediate).
  delaysMs?: readonly number[];
  // Async sleep function — injectable so tests can run instantly.
  sleep?: (ms: number) => Promise<void>;
}

export const DEFAULT_BACKOFF_DELAYS = Object.freeze([200, 500, 1_000, 2_000, 5_000]);

const defaultSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/**
 * withBackoff runs `fn` with retries on rejection: attempt #1 fires
 * immediately, then waits delaysMs[0] before attempt #2, etc. Total
 * attempts = delays.length + 1. The last error propagates if every
 * attempt fails.
 */
export async function withBackoff<T>(
  fn: () => Promise<T>,
  opts: BackoffOptions = {},
): Promise<T> {
  const delays = opts.delaysMs ?? DEFAULT_BACKOFF_DELAYS;
  const sleep = opts.sleep ?? defaultSleep;
  let lastErr: unknown;
  for (let attempt = 0; attempt <= delays.length; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (attempt === delays.length) break;
      await sleep(delays[attempt]);
    }
  }
  throw lastErr;
}
