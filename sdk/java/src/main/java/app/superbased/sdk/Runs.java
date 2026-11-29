package app.superbased.sdk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Run control over the SDK control API (AI gateway wave 2, lane W2-RUN, gap
 * row J3): start a run with the caps the app declares, read it back, kill it
 * and every run below it. Online only: {@code <org url>/v1/sdk/runs} with the
 * SDK key (scope {@code sdk:write}), the organization's AI gateway being what
 * holds runs; the destination must be {@code online} or {@code both} with an
 * org URL and an SDK key.
 *
 * <p>Unlike scores and prompts these throw: the caller needs the answer (a
 * started run, a run's state) to go on. A failure throws
 * {@link RunControlException}; a bad run id or no service throws
 * {@link RunLimits.ProblemException} before any call.
 */
public final class Runs {
  /** The SDK control API's runs collection. */
  public static final String RUNS_PATH = "/v1/sdk/runs";

  private Runs() {}

  /** A run control call failed: {@link #status()} is the HTTP status (0: no answer), {@link #code()} the control API's error code or a client reason. */
  public static final class RunControlException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final int status;
    private final String code;
    private final PlanRefusalException planRefusal;

    RunControlException(String what, int status, String code, String detail, PlanRefusalException planRefusal) {
      super(what + " failed: " + (status != 0 ? "HTTP " + status + " " : "") + code + (detail == null || detail.isEmpty() ? "" : ": " + detail), planRefusal);
      this.status = status;
      this.code = code;
      this.planRefusal = planRefusal;
    }

    public int status() {
      return status;
    }

    public String code() {
      return code;
    }

    /** The org's plan refusal behind this failure, or null. */
    public PlanRefusalException planRefusal() {
      return planRefusal;
    }
  }

  /** A run as the gateway holds it (the {@code run} object of the control API's answers). */
  public static final class RunView {
    private final String runId;
    private final String parentRunId;
    private final String service;
    private final long depth;
    private final Long capRequests;
    private final Double capUsd;
    private final Long capTokens;
    private final Long capWallClockSeconds;
    private final long usedRequests;
    private final double usedUsd;
    private final long usedTokens;
    private final double heldUsd;
    private final long heldTokens;
    private final String startedAt;
    private final String deadlineAt;
    private final String killedAt;
    private final String killReason;
    private final String state;

    private RunView(Map<String, Object> o) {
      Map<String, Object> caps = obj(o.get("caps"));
      Map<String, Object> used = obj(o.get("used"));
      Map<String, Object> held = obj(o.get("held"));
      runId = (String) o.get("run_id");
      parentRunId = strOrNull(o.get("parent_run_id"));
      service = o.get("service") instanceof String ? (String) o.get("service") : "";
      depth = whole(o.get("depth"), 0L);
      capRequests = whole(caps.get("requests"), null);
      capUsd = num(caps.get("usd"));
      capTokens = whole(caps.get("tokens"), null);
      capWallClockSeconds = whole(caps.get("wall_clock_seconds"), null);
      usedRequests = whole(used.get("requests"), 0L);
      usedUsd = num(used.get("usd")) == null ? 0 : num(used.get("usd"));
      usedTokens = whole(used.get("tokens"), 0L);
      heldUsd = num(held.get("usd")) == null ? 0 : num(held.get("usd"));
      heldTokens = whole(held.get("tokens"), 0L);
      startedAt = strOrNull(o.get("started_at"));
      deadlineAt = strOrNull(o.get("deadline_at"));
      killedAt = strOrNull(o.get("killed_at"));
      killReason = strOrNull(o.get("kill_reason"));
      state = o.get("state") instanceof String ? (String) o.get("state") : "";
    }

    /** A control API {@code run} object as a RunView, or null when it is not one. */
    @SuppressWarnings("unchecked")
    public static RunView fromMap(Object o) {
      if (!(o instanceof Map) || !(((Map<String, Object>) o).get("run_id") instanceof String) || ((String) ((Map<String, Object>) o).get("run_id")).isEmpty()) {
        return null;
      }
      return new RunView((Map<String, Object>) o);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object v) {
      return v instanceof Map ? (Map<String, Object>) v : Map.of();
    }

    private static String strOrNull(Object v) {
      return v instanceof String && !((String) v).isEmpty() ? (String) v : null;
    }

    private static Double num(Object v) {
      if (v instanceof Number) {
        double d = ((Number) v).doubleValue();
        return Double.isFinite(d) ? d : null;
      }
      return null;
    }

    private static Long whole(Object v, Long dflt) {
      Double d = num(v);
      return d == null ? dflt : (Long) Math.round(d);
    }

    public String runId() {
      return runId;
    }

    /** The parent run, or null for a root run. */
    public String parentRunId() {
      return parentRunId;
    }

    public String service() {
      return service;
    }

    /** 0 for a root run, the parent's depth plus one for a child. */
    public long depth() {
      return depth;
    }

    /** The request cap in force, or null (uncapped). */
    public Long capRequests() {
      return capRequests;
    }

    /** The spend cap in force, or null. */
    public Double capUsd() {
      return capUsd;
    }

    /** The token cap in force, or null. */
    public Long capTokens() {
      return capTokens;
    }

    /** The wall-clock cap in force, in seconds, or null. */
    public Long capWallClockSeconds() {
      return capWallClockSeconds;
    }

    public long usedRequests() {
      return usedRequests;
    }

    public double usedUsd() {
      return usedUsd;
    }

    public long usedTokens() {
      return usedTokens;
    }

    /** What calls in flight hold against the spend cap. */
    public double heldUsd() {
      return heldUsd;
    }

    /** What calls in flight hold against the token cap. */
    public long heldTokens() {
      return heldTokens;
    }

    public String startedAt() {
      return startedAt;
    }

    public String deadlineAt() {
      return deadlineAt;
    }

    public String killedAt() {
      return killedAt;
    }

    public String killReason() {
      return killReason;
    }

    /** {@code open}, {@code killed} or {@code expired}. */
    public String state() {
      return state;
    }

    @Override
    public String toString() {
      return "RunView{runId=" + runId + ", parentRunId=" + parentRunId + ", service=" + service + ", depth=" + depth + ", state=" + state + "}";
    }
  }

  /**
   * Start a run on the organization's AI gateway with the caps {@code limits}
   * declares ({@code POST /v1/sdk/runs}, body
   * {@link RunLimits#runStartBody}). Declared caps only lower the org's or
   * service's default run caps.
   *
   * @return the run as the gateway holds it
   * @throws RunLimits.ProblemException {@code bad_service} or {@code bad_run_id}, before any call
   * @throws RunControlException when the call fails
   */
  public static RunView start(RunLimits limits, String service) {
    Map<String, Object> body = limits.runStartBody(service);
    return runOf(call("start run", "POST", RUNS_PATH, null, body));
  }

  /**
   * Kill a run and every run below it ({@code POST /v1/sdk/runs/{run_id}/kill}):
   * the gateway refuses their later requests with {@code run_killed}.
   *
   * @return the ids of the runs killed
   */
  public static List<String> kill(String service, String runId, String reason) {
    check(service, runId);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("service", service);
    body.put("reason", reason == null ? "" : reason);
    Map<String, Object> o = call("kill run", "POST", RUNS_PATH + "/" + Http.escapeSegment(runId) + "/kill", null, body);
    if (!(o.get("killed") instanceof List)) {
      throw new RunControlException("kill run", 200, "bad_response", "the answer carries no killed list", null);
    }
    List<String> out = new ArrayList<>();
    for (Object x : (List<?>) o.get("killed")) {
      if (x instanceof String) {
        out.add((String) x);
      }
    }
    return Collections.unmodifiableList(out);
  }

  /** Read a run back ({@code GET /v1/sdk/runs/{run_id}?service=...}). */
  public static RunView get(String service, String runId) {
    check(service, runId);
    Map<String, Object> query = new LinkedHashMap<>();
    query.put("service", service);
    return runOf(call("get run", "GET", RUNS_PATH + "/" + Http.escapeSegment(runId), query, null));
  }

  private static void check(String service, String runId) {
    if (service == null || service.isBlank()) {
      throw new RunLimits.ProblemException(RunLimits.BAD_SERVICE, "a run call names the app's service");
    }
    if (runId == null) {
      throw new RunLimits.ProblemException(RunLimits.BAD_RUN_ID, "a run call names the run");
    }
    RunLimits.runHeaders(runId, null); // the run id rule
  }

  private static RunView runOf(Map<String, Object> o) {
    RunView v = RunView.fromMap(o.get("run"));
    if (v == null) {
      throw new RunControlException("run call", 200, "bad_response", "the answer carries no run", null);
    }
    return v;
  }

  private static Map<String, Object> call(String what, String method, String path, Map<String, ?> query, Object body) {
    Control.Side online = null;
    for (Control.Side s : Control.sides()) {
      if (Destination.ONLINE.equals(s.name)) {
        online = s;
        break;
      }
    }
    if (online == null) {
      throw new RunControlException(
          what, 0, "no_target", "runs live on the organization's AI gateway: use destination online (or both) with an org URL and an SDK key (" + Control.unavailableReason() + ")", null);
    }
    Http.Response resp = Http.request(method, Http.join(online.base, path, query), body, online.headers, online.timeout);
    PlanRefusalException refusal = resp.planRefusal();
    if (refusal != null) {
      PlanRefusalException.note(refusal, "");
    }
    if (resp.status == 0) {
      throw new RunControlException(what, 0, resp.timedOut ? "timeout" : "transport", resp.error, null);
    }
    if (!resp.ok()) {
      String code = resp.errorCode().isEmpty() ? "http_" + resp.status : resp.errorCode();
      Map<String, Object> o = resp.object();
      String msg = o != null && o.get("message") instanceof String ? (String) o.get("message") : "";
      throw new RunControlException(what, resp.status, code, msg, refusal);
    }
    Map<String, Object> o = resp.object();
    if (o == null) {
      throw new RunControlException(what, resp.status, "bad_response", "the answer is not a JSON object", null);
    }
    return o;
  }
}
