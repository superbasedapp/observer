package app.superbased.sdk;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A tool call, as parked with {@link Approvals#request} or presented again
 * with {@link Approvals#consume} (lane W3-APPROVALS). The decision is bound to
 * {@code tool}, {@code args}, {@code service} and {@code runId}, so redeem
 * with the same values. Every value is optional except the tool to park.
 */
public final class ApprovalCall {
  final String tool;
  final Map<String, Object> args;
  final String service;
  final String runId;
  final String reviewer;
  final String traceId;
  final String text;

  private ApprovalCall(Builder b) {
    tool = b.tool;
    args = b.args == null ? null : Collections.unmodifiableMap(new LinkedHashMap<>(b.args));
    service = b.service;
    runId = b.runId;
    reviewer = b.reviewer;
    traceId = b.traceId;
    text = b.text;
  }

  public static Builder builder() {
    return new Builder();
  }

  /** A call to {@code tool} with {@code args} (null: none). */
  public static ApprovalCall of(String tool, Map<String, ?> args) {
    return builder().tool(tool).args(args).build();
  }

  private static boolean set(String v) {
    return v != null && !v.isEmpty();
  }

  /**
   * The wire body: only the fields set; the service defaults to the one
   * {@code admit} sends; to park, the trace defaults to the current span's.
   */
  Map<String, Object> body(boolean park) {
    Map<String, Object> out = new LinkedHashMap<>();
    if (set(tool)) {
      out.put("tool", tool);
    }
    if (args != null) {
      out.put("args", args);
    }
    out.put("service", set(service) ? service : Admit.serviceName(Env.snapshot()));
    if (set(runId)) {
      out.put("run_id", runId);
    }
    if (park) {
      if (set(reviewer)) {
        out.put("reviewer", reviewer);
      }
      String trace = traceId != null ? traceId : AttributeContext.currentTraceId();
      if (set(trace)) {
        out.put("trace_id", trace);
      }
    } else if (set(text)) {
      out.put("text", text);
    }
    return out;
  }

  /** Builder of {@link ApprovalCall}. */
  public static final class Builder {
    private String tool;
    private Map<String, Object> args;
    private String service;
    private String runId;
    private String reviewer;
    private String traceId;
    private String text;

    private Builder() {}

    /** The tool's name: required to park; empty for a message-only admit approval. */
    public Builder tool(String v) {
      tool = v;
      return this;
    }

    /** The call's arguments (a JSON object). */
    public Builder args(Map<String, ?> v) {
      args = v == null ? null : new LinkedHashMap<>(v);
      return this;
    }

    /** The app's service. Default: the service name {@code admit} sends. */
    public Builder service(String v) {
      service = v;
      return this;
    }

    /** The run the call belongs to. */
    public Builder runId(String v) {
      runId = v;
      return this;
    }

    /** Park only: the member (id or email) who should decide; they must be on the organization's reviewer list. */
    public Builder reviewer(String v) {
      reviewer = v;
      return this;
    }

    /** Park only: the trace the call belongs to. Default: the current span's. */
    public Builder traceId(String v) {
      traceId = v;
      return this;
    }

    /** Consume only: the message of a message-only admit approval (hashed by the organization, never stored). */
    public Builder text(String v) {
      text = v;
      return this;
    }

    public ApprovalCall build() {
      return new ApprovalCall(this);
    }
  }
}
