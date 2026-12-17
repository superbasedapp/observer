package app.superbased.sdk;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.trace.ReadableSpan;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.logging.Level;

/**
 * The admission route of this process (ai-apps-seam contract 2.2, 2.3, 2.4
 * and 2.7): resolved at init, announced once, and the in-SDK policy, lease
 * and state-report clients behind it. {@link Admit} asks {@link #current()}
 * where a check goes.
 */
final class AdmitRoute {
  /** How often a held policy is re-pulled (ETag makes an unchanged pull a 304). */
  static final long POLICY_REFRESH_MS = 60_000;
  /** A policy state report is sent on a change, else at most once an hour. */
  static final long STATE_REPORT_EVERY_MS = 3_600_000;

  final String route;
  final String source;
  final String gateway;
  final String key;
  final Seam.PolicyClient policy;
  final Seam.RateBucket bucket = new Seam.RateBucket();
  Seam.LeaseClient lease;
  long pulledAt;
  boolean announced;
  long announcedVersion;
  String reportedState = "";
  long reportedAt;

  AdmitRoute(String route, String source, String gateway, String key, Seam.PolicyClient policy) {
    this.route = route;
    this.source = source;
    this.gateway = gateway;
    this.key = key;
    this.policy = policy;
  }

  private static final Object LOCK = new Object();
  private static AdmitRoute active;
  /** Init warnings already logged (each said once per process). */
  private static final java.util.Set<String> WARNED = new java.util.HashSet<>();
  private static String instanceId = "";
  static volatile Seam.Fetch fetch = Seam.HTTP;
  private static ExecutorService reporter;

  static String instanceId() {
    synchronized (LOCK) {
      if (instanceId.isEmpty()) {
        byte[] b = new byte[8];
        new SecureRandom().nextBytes(b);
        instanceId = Util.hex(b);
      }
      return instanceId;
    }
  }

  /** Resolve and store the route for {@code p} (init); announce a configured route. */
  static AdmitRoute configure(Destination.Plan p, Map<String, String> env, String argument, String pinArgument) {
    SdkFile.Record held = p.sdkHeld;
    String[] rs =
        Seam.resolveRoute(argument, env.get(Seam.ENV_ROUTE), held == null ? "" : held.admissionRoute, p.destination, p.source);
    String route = rs[0];
    String source = rs[1];
    String gateway = p.onlineReady ? p.gatewayUrl : "";
    if ((route.equals(Seam.IN_SDK) || route.equals(Seam.ORG)) && gateway.isEmpty() && !source.equals(Seam.SRC_LEGACY)) {
      throw new Seam.RouteException(
          "superbased: admission route "
              + route
              + " needs the organization's gateway and an SDK key: run superbased-sdk setup, or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY; see "
              + Seam.DOCS_ROUTE);
    }
    Seam.PolicyClient policy = null;
    if (route.equals(Seam.IN_SDK)) {
      String pin = Util.first(pinArgument, env.get(Seam.ENV_PIN), held == null ? "" : held.policyKeyPin);
      String org = Util.first(env.get(Seam.ENV_ORG_ID), held == null ? "" : held.orgId);
      pin = pin.strip().toLowerCase(java.util.Locale.ROOT);
      org = org.strip();
      // The bound app comes as a pair: the environment's, else the file's.
      String service = held == null ? "" : held.service;
      String environmentId = held == null ? "" : held.environmentId;
      String envService = env.get(Seam.ENV_BOUND_SERVICE);
      if (envService != null && !envService.strip().isEmpty()) {
        service = envService;
        String envEnvironment = env.get(Seam.ENV_BOUND_ENVIRONMENT_ID);
        environmentId = envEnvironment == null ? "" : envEnvironment;
      }
      service = service.strip();
      environmentId = environmentId.strip();
      String warning = Seam.seamCredentialWarning(pin, org, service);
      if (!warning.isEmpty()) {
        Seam.log(Level.WARNING, warning);
        pin = "";
      }
      policy =
          new Seam.PolicyClient(
              gateway,
              p.key,
              new Seam.Held(pin, org, service, environmentId),
              (m, u, h, b) -> fetch.send(m, u, h, b),
              // Next to the SDK-held credential file (read or not).
              PolicyFloor.path(SdkFile.path(env, SdkFile.windows())));
    }
    AdmitRoute st = new AdmitRoute(route, source, gateway, p.key, policy);
    synchronized (LOCK) {
      AdmitRoute old = active;
      active = st;
      if (old != null && old.lease != null) {
        releaseQuietly(old);
      }
    }
    // A configured route is announced at init; a derived one (legacy
    // destination, or none) at the first admit(), so an app that never
    // admits logs nothing new.
    if (source.equals(Seam.SRC_ARGUMENT) || source.equals(Seam.SRC_ENV) || source.equals(Seam.SRC_SDK_FILE)) {
      st.announce();
    }
    // The edge route asks this machine; say once, not as a connection error
    // on every admit(), that nothing there answers an admission check.
    if ((route.equals(Seam.EDGE) || route.equals(Seam.BOTH)) && !p.machineAdmitWhy.isEmpty()) {
      String line = Destination.MACHINE_INIT_WARNING.replace("{route}", route).replace("{why}", p.machineAdmitWhy);
      boolean first;
      synchronized (LOCK) {
        first = WARNED.add(line);
      }
      if (first) {
        Seam.log(Level.WARNING, line);
      }
    }
    return st;
  }

  /** The route init configured; before init, the environment's (never stored). */
  static AdmitRoute current(Map<String, String> env) {
    synchronized (LOCK) {
      if (active != null) {
        return active;
      }
    }
    String org = Util.first(env.get("SUPERBASED_ORG_URL")).strip();
    String[] rs;
    try {
      rs = Seam.resolveRoute(null, env.get(Seam.ENV_ROUTE), null, org.isEmpty() ? "" : Destination.ONLINE, org.isEmpty() ? Seam.SRC_DEFAULT : "inferred");
    } catch (Seam.RouteException e) {
      rs = new String[] {Seam.NONE, Seam.SRC_DEFAULT};
    }
    String route = rs[0].equals(Seam.IN_SDK) ? Seam.ORG : rs[0];
    return new AdmitRoute(route, rs[1], Http.stripRight(org, '/'), Util.first(env.get("SUPERBASED_API_KEY")), null);
  }

  synchronized void announce() {
    if (!announced) {
      announced = true;
      Seam.log(Level.INFO, Seam.announceLine(route, source, 0));
    }
  }

  long policyVersion() {
    return policy == null ? 0 : policy.version();
  }

  // --- the in-SDK check ----------------------------------------------------------------------

  /** The in-SDK verdict, or null when the request goes to the org check. */
  Verdict inSdk(String message, AdmitOptions o, Map<String, String> env, long startedNanos) {
    Seam.PolicyClient pol = policy;
    if (pol == null || pol.pin.isEmpty()) {
      return null;
    }
    boolean due;
    synchronized (this) {
      long now = System.currentTimeMillis();
      due = pulledAt == 0 || now - pulledAt >= POLICY_REFRESH_MS;
      if (due) {
        pulledAt = now;
      }
    }
    if (due) {
      pol.refresh();
      long v = pol.version();
      synchronized (this) {
        if (v > 0 && v != announcedVersion) {
          announcedVersion = v;
          Seam.log(Level.INFO, Seam.announceLine(route, source, v));
        }
      }
      reportState(false);
    }
    Seam.PolicyCheck acc = pol.accepted();
    if (acc == null || acc.judged || acc.body == null) {
      return null;
    }
    Seam.LeaseClient lc;
    synchronized (this) {
      if (lease == null) {
        lease = new Seam.LeaseClient(this::leasePost, instanceId(), System::currentTimeMillis);
        lc = lease;
      } else {
        lc = null;
      }
    }
    if (lc != null) {
      lc.acquire();
    }
    Seam.LeaseDecision d = lease.check();
    long ms = (System.nanoTime() - startedNanos) / 1_000_000L;
    if (d.where.equals("org")) {
      return null;
    }
    Verdict out = new Verdict();
    out.latencyMs = ms;
    if (d.where.equals("deny")) {
      out.allowed = false;
      out.decision = "deny";
      out.severity = "warn";
      out.criterion = "budget.lease";
      out.reason = d.reason;
      out.mode = "enforce";
      return out;
    }
    Seam.Request r = new Seam.Request();
    r.text = message == null ? "" : message;
    // The applies_to subject is the verified bound service (finding M1), never the app's own
    // service.name.
    r.service = acc.service;
    int dot = key.indexOf('.');
    r.keyId = dot > 0 ? key.substring(0, dot) : key;
    r.model = o.model;
    r.models = o.models;
    r.provider = o.provider;
    r.tags = o.tags;
    Seam.LocalVerdict v = Seam.evaluate(acc.body, r, bucket);
    out.allowed = v.allowed;
    out.decision = v.decision;
    out.severity = v.severity;
    out.criterion = v.criterion;
    out.reason = v.reason;
    out.mode = v.mode;
    out.degraded = v.degraded.isEmpty() ? d.degraded : v.degraded;
    out.retryAfterMs = v.retryAfterMs;
    return out;
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> leasePost(Map<String, Object> body) {
    try {
      Seam.Reply r = fetch.send("POST", gateway + "/v1/sdk/lease", jsonHeaders(), Json.write(body));
      if (r.status != 200) {
        return null;
      }
      Object parsed = Json.parse(r.body);
      return parsed instanceof Map ? (Map<String, Object>) parsed : null;
    } catch (Exception e) {
      return null;
    }
  }

  private Map<String, String> jsonHeaders() {
    Map<String, String> h = new LinkedHashMap<>();
    h.put("Authorization", "Bearer " + key);
    h.put("Content-Type", "application/json");
    h.put("Accept", "application/json");
    return h;
  }

  // --- the policy state report (2.4) ------------------------------------------------------------

  /**
   * Send POST /v1/sdk/policy/state on a status or version change and at most
   * once an hour otherwise, off the request path. Only with a gateway and a
   * key (an edge or unconfigured route has no one to tell).
   */
  void reportState(boolean force) {
    if (gateway.isEmpty() || key.isEmpty()) {
      return;
    }
    Map<String, Object> body =
        policy != null
            ? policy.stateReport(instanceId(), route, source)
            : Seam.stateReportNoPolicy(instanceId(), route, source);
    String sig = body.get("status") + "|" + body.get("applied_version") + "|" + body.getOrDefault("reject_code", "");
    long now = System.currentTimeMillis();
    synchronized (this) {
      if (!force && sig.equals(reportedState) && now - reportedAt < STATE_REPORT_EVERY_MS) {
        return;
      }
      reportedState = sig;
      reportedAt = now;
    }
    String json = Json.write(body);
    Runnable send =
        () -> {
          try {
            fetch.send("POST", gateway + "/v1/sdk/policy/state", jsonHeaders(), json);
          } catch (Exception e) {
            // a report that cannot be sent is retried at the next change or hour
          }
        };
    synchronized (LOCK) {
      if (reporter == null) {
        reporter =
            Executors.newSingleThreadExecutor(
                run -> {
                  Thread t = new Thread(run, "superbased-policy-state");
                  t.setDaemon(true);
                  return t;
                });
      }
      reporter.execute(send);
    }
  }

  // --- the lease draw -----------------------------------------------------------------------------

  private static final AttributeKey<Long> TOTAL = AttributeKey.longKey(Keys.TOTAL_TOKENS);
  private static final AttributeKey<Long> INPUT = AttributeKey.longKey(Keys.INPUT_TOKENS);
  private static final AttributeKey<Long> OUTPUT = AttributeKey.longKey(Keys.OUTPUT_TOKENS);

  /**
   * Draw a finished LLM span's tokens from the held slices: the span's
   * {@code gen_ai.usage.total_tokens}, else input + output. Spans the SDK's
   * helpers (setUsage) and auto-instrumentation write both reach here.
   */
  static void drawFromSpan(ReadableSpan span) {
    AdmitRoute st;
    synchronized (LOCK) {
      st = active;
    }
    if (st == null || st.lease == null || !st.lease.holding()) {
      return;
    }
    try {
      Long total = span.getAttribute(TOTAL);
      long tokens;
      if (total != null) {
        tokens = total;
      } else {
        Long in = span.getAttribute(INPUT);
        Long out = span.getAttribute(OUTPUT);
        tokens = (in == null ? 0 : in) + (out == null ? 0 : out);
      }
      if (tokens > 0) {
        st.lease.record(tokens);
      }
    } catch (RuntimeException e) {
      // a draw never breaks span export
    }
  }

  private static void releaseQuietly(AdmitRoute st) {
    try {
      st.lease.release();
    } catch (RuntimeException e) {
      // best effort: the org reclaims an unreleased lease at its TTL
    }
  }

  /** Settle the held slices at what was spent (shutdown). */
  static void release() {
    AdmitRoute st;
    synchronized (LOCK) {
      st = active;
    }
    if (st != null && st.lease != null) {
      releaseQuietly(st);
    }
  }

  /** Stamp the route on the current span (every verdict carries it). */
  static void stamp(AdmitRoute st) {
    try {
      Span sp = Span.current();
      if (st == null || !sp.isRecording()) {
        return;
      }
      sp.setAttribute(Seam.ATTR_ROUTE, st.route);
      sp.setAttribute(Seam.ATTR_ROUTE_SOURCE, st.source);
      sp.setAttribute(Seam.ATTR_POLICY_VERSION, st.policyVersion());
    } catch (RuntimeException e) {
      // never raises
    }
  }

  static void resetForTests() {
    synchronized (LOCK) {
      active = null;
      WARNED.clear();
      fetch = Seam.HTTP;
    }
  }
}
