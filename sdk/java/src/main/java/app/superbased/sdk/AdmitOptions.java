package app.superbased.sdk;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The options of {@link Superbased#admit(String, AdmitOptions)}. Every value
 * is optional: identity defaults to the request scope, then init()'s; the
 * address to the plan of init() (contract destination.md section 8).
 */
public final class AdmitOptions {
  final String tenant;
  final String user;
  final String session;
  final String traceId;
  final String requestId;
  final String endpoint;
  final String orgUrl;
  final String apiKey;
  final Map<String, String> headers;
  final Duration timeout;
  final Boolean failClosed;
  // App approvals (lane W3-APPROVALS): sent to the organization's admit
  // route only, never to a machine's admission check; unset is not sent.
  final String tool;
  final Map<String, Object> args;
  final String runId;
  final String reviewer;
  final boolean defer;

  private AdmitOptions(Builder b) {
    tenant = b.tenant;
    user = b.user;
    session = b.session;
    traceId = b.traceId;
    requestId = b.requestId;
    endpoint = b.endpoint;
    orgUrl = b.orgUrl;
    apiKey = b.apiKey;
    headers = b.headers == null ? null : Map.copyOf(b.headers);
    timeout = b.timeout;
    failClosed = b.failClosed;
    tool = b.tool;
    args = b.args == null ? null : Collections.unmodifiableMap(new LinkedHashMap<>(b.args));
    runId = b.runId;
    reviewer = b.reviewer;
    defer = b.defer;
  }

  /** The app approval fields admit sends to the organization's admit route: only those set. */
  Map<String, Object> deferFields() {
    Map<String, Object> out = new LinkedHashMap<>();
    if (tool != null && !tool.isEmpty()) {
      out.put("tool", tool);
    }
    if (args != null) {
      out.put("args", args);
    }
    if (runId != null && !runId.isEmpty()) {
      out.put("run_id", runId);
    }
    if (reviewer != null && !reviewer.isEmpty()) {
      out.put("reviewer", reviewer);
    }
    if (defer) {
      out.put("defer", true);
    }
    return out;
  }

  public static AdmitOptions defaults() {
    return builder().build();
  }

  public static Builder builder() {
    return new Builder();
  }

  /** Builder of {@link AdmitOptions}. */
  public static final class Builder {
    private String tenant;
    private String user;
    private String session;
    private String traceId;
    private String requestId;
    private String endpoint;
    private String orgUrl;
    private String apiKey;
    private Map<String, String> headers;
    private Duration timeout;
    private Boolean failClosed;
    private String tool;
    private Map<String, Object> args;
    private String runId;
    private String reviewer;
    private boolean defer;

    private Builder() {}

    public Builder tenant(String v) {
      tenant = v;
      return this;
    }

    public Builder user(String v) {
      user = v;
      return this;
    }

    public Builder session(String v) {
      session = v;
      return this;
    }

    public Builder traceId(String v) {
      traceId = v;
      return this;
    }

    public Builder requestId(String v) {
      requestId = v;
      return this;
    }

    /** A full admission URL (wins over everything else). */
    public Builder endpoint(String v) {
      endpoint = v;
      return this;
    }

    /** An organization gateway base: {@code <org>/v1/sdk/admit}. */
    public Builder orgUrl(String v) {
      orgUrl = v;
      return this;
    }

    /** An explicit credential (the only one ever sent to a loopback endpoint). */
    public Builder apiKey(String v) {
      apiKey = v;
      return this;
    }

    /** Headers added to (or overriding) the request's. */
    public Builder headers(Map<String, String> v) {
      headers = v == null ? null : new LinkedHashMap<>(v);
      return this;
    }

    /** Default: the server's advertised recommended timeout once seen, else 12 s. */
    public Builder timeout(Duration v) {
      timeout = v;
      return this;
    }

    /** Deny when no decision could be obtained ({@code SUPERBASED_ADMISSION_FAIL_CLOSED}). */
    public Builder failClosed(boolean v) {
      failClosed = v;
      return this;
    }

    // --- app approvals (lane W3-APPROVALS): sent to the organization's admit route only ---

    /** The tool call being admitted; an approval is bound to it. */
    public Builder tool(String v) {
      tool = v;
      return this;
    }

    /** The tool call's arguments (a JSON object); an approval is bound to them. */
    public Builder args(Map<String, ?> v) {
      args = v == null ? null : new LinkedHashMap<>(v);
      return this;
    }

    /** The run the call belongs to; an approval is bound to it. */
    public Builder runId(String v) {
      runId = v;
      return this;
    }

    /** The member (id or email) who should decide; they must be on the organization's reviewer list. */
    public Builder reviewer(String v) {
      reviewer = v;
      return this;
    }

    /**
     * Wait for a person on an {@code ask}: with the organization's app
     * approvals on, the answer is not allowed, {@code code()} is
     * {@code approval_required} and {@code approvalId()} names the approval to
     * wait on ({@link Approvals#waitFor}) and redeem ({@link Approvals#consume}).
     */
    public Builder defer(boolean v) {
      defer = v;
      return this;
    }

    public AdmitOptions build() {
      return new AdmitOptions(this);
    }
  }
}
