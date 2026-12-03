package app.superbased.sdk;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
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
  // The request subject a policy's applies_to selector and allow-lists read
  // (ai-apps-seam C11); sent only when set.
  final String model;
  final List<String> models;
  final String provider;
  final List<String> tags;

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
    model = b.model == null ? "" : b.model;
    models = b.models == null ? List.of() : List.copyOf(b.models);
    provider = b.provider == null ? "" : b.provider;
    tags = b.tags == null ? List.of() : List.copyOf(b.tags);
  }

  /** The request subject fields admit sends: only those set. */
  Map<String, Object> subjectFields() {
    Map<String, Object> out = new LinkedHashMap<>();
    if (!model.isEmpty()) {
      out.put("model", model);
    }
    if (!provider.isEmpty()) {
      out.put("provider", provider);
    }
    if (!models.isEmpty()) {
      out.put("models", models);
    }
    if (!tags.isEmpty()) {
      out.put("tags", tags);
    }
    return out;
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
    private String model;
    private List<String> models;
    private String provider;
    private List<String> tags;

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

    /** The model the request will call; a policy's {@code allow.models} and {@code applies_to.models} read it. */
    public Builder model(String v) {
      model = v;
      return this;
    }

    /** Fallback models the request may call; any one may satisfy {@code allow.models}. */
    public Builder models(List<String> v) {
      models = v;
      return this;
    }

    /** The model provider (e.g. {@code openai}); a policy's {@code allow.providers} reads it. */
    public Builder provider(String v) {
      provider = v;
      return this;
    }

    /** The request's tags; a policy's {@code applies_to.tags} reads them. */
    public Builder tags(List<String> v) {
      tags = v;
      return this;
    }

    public AdmitOptions build() {
      return new AdmitOptions(this);
    }
  }
}
