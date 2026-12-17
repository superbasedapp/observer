// The row shapes the Plane A components draw (B5-0, 2026-11-19).
//
// Each is the structural subset a component reads, so the org dashboard's
// rollup rows (web2/src/lib/api.ts ObsTraceListRow, ObsSpanDetail, ...) and
// the node's /api/obs/* rows both satisfy it without an adapter. A field the
// node store does not have is optional here.

/** Content-free eval chip: name, label, score; the rationale stays behind an
 *  audited viewer on the org. */
export interface PlaneAEvalChip {
  name: string;
  label: string;
  score: number;
  explanation?: string;
  span_id?: string;
}

/** Why an end user is empty: the source withheld it, or none was named. */
export type EndUserState = "present" | "none" | "not_shared" | "unknown";

/** The hosted app's identity on a trace or session row (otelident). */
export interface PlaneATraceIdentity {
  end_user?: string;
  end_user_hash?: string;
  end_user_state?: EndUserState;
  tenant?: string;
  service?: string;
  environment?: string;
  release?: string;
  tags?: string[];
  metadata?: Record<string, string>;
}

/** The proxy-exact wedge on a span (joined from api_turns by request id). */
export interface PlaneAProxyEnrichment {
  found: boolean;
  provider: string;
  model: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_creation_tokens: number;
  cost_usd: number;
}

/** One span as the inspector draws it. */
export interface PlaneASpan {
  span_id: string;
  parent_span_id: string;
  kind: string;
  name: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  status: string;
  model: string;
  provider: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  total_tokens: number;
  /** The span's cost; null when nothing priced it (a tool or agent span
   *  with no model call reads a dash, an unpriced call "Unpriced"). */
  cost_usd: number | null;
  cost_source: string;
  request_id: string;
  enrichment?: PlaneAProxyEnrichment;
  /** Every kept number (W4-2, contracts/cost-source.md section 3): the
   *  org's JSON text or the machine's object. */
  cost_detail?: unknown;
  /** Exact minus reported; null/absent unless the source is exact. */
  cost_delta_usd?: number | null;
  gateway_request_id?: string;
  /** The provider of a model call this HTTP span made that no
   *  instrumentation recorded (decision L-455), else absent: the view shows
   *  "model call seen, not instrumented", unpriced, with no model or tokens. */
  uninstrumented_model_call?: string;
  /** Which fix fits that call (internal/genaiattr MissedCallHint:
   *  vercel_ai_sdk | nodejs | python | generic); absent from an older server,
   *  which reads as generic. */
  uninstrumented_hint?: string;
  /** A Vercel AI SDK call recorded with no model under it
   *  (genaiattr.UnrecordedAISDKCalls). */
  ai_sdk_no_model?: boolean;
  /** The refusal code of a call the AI gateway refused that this span
   *  stands for (CV3-11, org only): the tree shows it refused, not served. */
  gateway_refusal?: string;
  /** The span's error type (`error.type`, else its first exception's). */
  error_type?: string;
  /** The span's status message where the view may show it inline (the
   *  machine, whose content is its own). The org sends only
   *  has_status_message; the text comes from the audited content read. */
  status_message?: string;
  /** True when a status message was kept for this span. */
  has_status_message?: boolean;
  /** What a generic span did, read from its attribute keys by the server
   *  (http_server | http_client | http | database | rpc | messaging; org
   *  only, lane L-497): the tree and the overview show it instead of the
   *  stored kind. Display only. */
  display_kind?: string;
  /** The attributes the view may show without the content read (org: the
   *  ones the gateway's classifier calls operational metadata). */
  attributes?: Record<string, unknown>;
  /** Metadata attributes stored only as a hash or cut, by state (hashed,
   *  cut), never the hash (org: a request key stored before it was
   *  promoted to metadata). */
  not_kept_attributes?: Record<string, string>;
  /** How many more attributes the span kept that come only from the
   *  audited content read (org). */
  content_attributes?: number;
  /** The span's exception events, without message or stack (org). */
  exceptions?: PlaneASpanException[];
  /** Exception events past the per-span cap, not kept (org). */
  exceptions_dropped?: number;
}

/** One exception a span recorded (an `exception` span event), metadata
 *  only; message and stack come from PlaneASpanContent. */
export interface PlaneASpanException {
  time?: string;
  /** The exception type; absent with type_hashed when only a hash was kept. */
  type?: string;
  type_hashed?: boolean;
  /** The innermost frame "function (file:line)". */
  top_frame?: string;
  /** parsed | unparsed | hashed | cut | absent */
  stack_state?: string;
  /** kept | hashed | cut | absent */
  message_state?: string;
}

/** One span's content-gated detail from the audited content read (org,
 *  read:content): the status message, the content attributes and each
 *  exception's message and stack, kept values only. */
export interface PlaneASpanContent {
  span_id: string;
  status_message?: string;
  attributes?: Record<string, unknown>;
  /** Content attributes kept only as a hash or cut: never shown. */
  attributes_not_kept?: number;
  /** In the order of PlaneASpan.exceptions. */
  exceptions?: { message?: string; stacktrace?: string }[];
}

/** The trace header line's fields. `email` (who pushed it) exists only on
 *  the org. */
export interface PlaneATraceHeader {
  status: string;
  duration_ms: number;
  /** The trace total, paired with cost_provenance (the server computes the
   *  two together); null when no span of it is priced. */
  cost_usd: number | null;
  total_tokens: number;
  started_at: string;
  source: string;
  email?: string;
  session_id?: string;
  /** Where the trace's cost came from (W4-2, contracts/cost-source.md
   *  section 5); absent from a server that predates it. */
  cost_provenance?: PlaneACostProvenance | null;
}

/** A trace's cost provenance (costSource.ts CostProvenance). */
export interface PlaneACostProvenance {
  label: string;
  complete: boolean;
  sources: Record<string, number>;
}

/** One captured content body (prompt, response, tool I/O). */
export interface PlaneAContentEntry {
  span_id: string;
  kind: string;
  content_hash: string;
  content: string;
  has_raw: boolean;
  timestamp: string;
}
