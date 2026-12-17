package app.superbased.sdk;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.logs.LoggerProvider;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.TracerProvider;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.exporter.internal.otlp.metrics.MetricsRequestMarshaler;
import io.opentelemetry.sdk.common.CompletableResultCode;
import io.opentelemetry.sdk.metrics.InstrumentType;
import io.opentelemetry.sdk.metrics.data.AggregationTemporality;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.metrics.export.MetricExporter;
import io.opentelemetry.sdk.resources.Resource;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * The three collectors (logs, uncaught exceptions, runtime metrics): their
 * states, the one note or warning each situation gets, the whoami check,
 * the core's OTLP metrics exporter and the add-on (sdk/contract
 * collector-cases.json; contracts/collectors.md). Logs and metrics go only to
 * the organization's gateway, with the traces' Authorization.
 */
final class Collectors {
  static final String OFF = "off";
  static final String ON = "on";
  static final String ADDON_MISSING = "addon_missing";
  static final String UNAVAILABLE = "unavailable";
  static final String NOT_ONLINE = "not_online";
  static final String SIGNAL_REFUSED = "signal_refused";
  static final String PAUSED = "paused";
  static final String SERVERLESS_OFF = "serverless_off";

  static final String METRICS_PATH = "/v1/metrics";
  static final String WHOAMI_PATH = "/v1/sdk/whoami";
  static final String INSTANCE_ATTRIBUTE = "service.instance.id";

  /** Never on the logs or metrics resource: command lines and paths can carry secrets. */
  static final List<String> FORBIDDEN_RESOURCE_ATTRIBUTES =
      List.of("process.command", "process.command_line", "process.command_args", "process.executable.path", "process.owner");

  /** A random id per process start (section runtime_metrics). */
  static final String INSTANCE_ID = UUID.randomUUID().toString();

  private Collectors() {}

  /** The counts diagnostics() reports; every one starts at 0. */
  static final class Stats {
    final AtomicLong logsExported = new AtomicLong();
    final AtomicLong logsFailedExports = new AtomicLong();
    final AtomicLong rateCap = new AtomicLong();
    final AtomicLong duplicate = new AtomicLong();
    final AtomicLong queueFull = new AtomicLong();
    final AtomicLong paused = new AtomicLong();
    final AtomicLong self = new AtomicLong();
    final AtomicLong metricsExports = new AtomicLong();
    final AtomicLong metricsFailedExports = new AtomicLong();

    void reset() {
      for (AtomicLong a :
          List.of(logsExported, logsFailedExports, rateCap, duplicate, queueFull, paused, self, metricsExports, metricsFailedExports)) {
        a.set(0);
      }
    }
  }

  static final Stats STATS = new Stats();

  /** How the core finds the add-on (tests replace it). */
  static volatile Supplier<ApmSeam.Addon> addonLoader = Collectors::loadAddon;

  /** Test hook: sees each metrics batch before it is sent. */
  static volatile java.util.function.Consumer<Collection<MetricData>> metricsTap;

  private static final Object LOCK = new Object();
  private static CollectorSettings settings = CollectorSettings.defaults();
  private static String logsState = OFF;
  private static String metricsState = OFF;
  private static volatile LogCollector logs;
  private static String logsKey;
  private static ApmSeam.Handle bridges;
  private static ApmSeam.Handle metrics;
  private static MetricsSender metricsSender;
  private static String metricsKey;
  private static volatile boolean metricsRefused;
  private static volatile CompletableFuture<Void> whoami = CompletableFuture.completedFuture(null);
  private static final List<String> NOTES = new ArrayList<>();
  private static final List<String> WARNINGS = new ArrayList<>();
  private static final Set<String> LOGGED = new HashSet<>();

  // --- notes and warnings ---------------------------------------------------------------------

  private static void note(String n) {
    synchronized (NOTES) {
      NOTES.add(n);
    }
    synchronized (LOGGED) {
      if (!LOGGED.add("i:" + n)) {
        return;
      }
    }
    Util.info(n);
  }

  /** One warning line (logged once per process, listed in diagnostics). */
  static void warnLine(String w) {
    synchronized (NOTES) {
      WARNINGS.add(w);
    }
    synchronized (LOGGED) {
      if (!LOGGED.add("w:" + w)) {
        return;
      }
    }
    Util.warn(w);
  }

  /** The warning when the key or the organization refuses {@code signal}. */
  static void refusedWarning(String signal, String why) {
    warnLine(
        why
            + ": "
            + signal
            + " are not sent for the life of this process (use an SDK key with the "
            + signal
            + " signal, and check Telemetry Ingest > Signal acceptance; traces are not affected)");
  }

  static List<String> notes() {
    synchronized (NOTES) {
      return new ArrayList<>(NOTES);
    }
  }

  static List<String> warnings() {
    synchronized (NOTES) {
      return new ArrayList<>(WARNINGS);
    }
  }

  // --- configure ------------------------------------------------------------------------------

  private static ApmSeam.Addon loadAddon() {
    try {
      Class<?> c = Class.forName(ApmSeam.ADDON_CLASS);
      Object o = c.getDeclaredConstructor().newInstance();
      return o instanceof ApmSeam.Addon ? (ApmSeam.Addon) o : null;
    } catch (ReflectiveOperationException | LinkageError | RuntimeException e) {
      return null;
    }
  }

  /** Whether a class is on the class path (never initialised). */
  static boolean present(String cls) {
    try {
      Class.forName(cls, false, Collectors.class.getClassLoader());
      return true;
    } catch (ClassNotFoundException | LinkageError e) {
      return false;
    }
  }

  /** The logs and metrics resource: the trace resource plus service.instance.id, minus the forbidden keys. */
  static Resource resource(Settings s, Map<String, Object> identity) {
    Map<String, Object> attrs = new LinkedHashMap<>(s.resourceAttributes);
    attrs.putAll(identity);
    attrs.put(Keys.SERVICE_NAME, s.serviceName);
    Object have = attrs.get(INSTANCE_ATTRIBUTE);
    if (have == null || String.valueOf(have).isBlank()) {
      attrs.put(INSTANCE_ATTRIBUTE, INSTANCE_ID);
    }
    for (String k : FORBIDDEN_RESOURCE_ATTRIBUTES) {
      attrs.remove(k);
    }
    Resource r = Resource.getDefault().merge(Resource.create(Attr.of(attrs)));
    return r.toBuilder().removeIf(k -> FORBIDDEN_RESOURCE_ATTRIBUTES.contains(k.getKey())).build();
  }

  /** The online export target, or null when the plan has none. */
  private static Destination.Target online(Destination.Plan p) {
    if (p == null || !p.onlineEnabled()) {
      return null;
    }
    for (Destination.Target t : p.exporters) {
      if (Destination.ONLINE.equals(t.name)) {
        return t;
      }
    }
    return null;
  }

  /**
   * Start, keep or stop each collector for one init(). Never throws for a
   * runtime condition: a missing add-on, a local destination or a refused
   * signal is a state with one note or warning.
   */
  static void configure(
      CollectorSettings cs, Settings s, Destination.Plan p, InitOptions o, Map<String, Object> identity, Duration shutdownTimeout) {
    synchronized (LOCK) {
      synchronized (NOTES) {
        NOTES.clear();
        WARNINGS.clear();
      }
      settings = cs;
      for (String w : cs.warnings) {
        warnLine(w);
      }
      Destination.Target target = online(p);
      boolean online = target != null;

      String ls = !cs.logsOn() ? OFF : online ? ON : NOT_ONLINE;
      String ms;
      if (!cs.metricsOn()) {
        ms = OFF;
      } else if (cs.serverless && "env".equals(cs.metricsSource)) {
        ms = SERVERLESS_OFF;
      } else if (!online) {
        ms = NOT_ONLINE;
      } else {
        ms = ON;
      }
      if (NOT_ONLINE.equals(ls) || NOT_ONLINE.equals(ms)) {
        note(
            p != null && (Destination.ONLINE.equals(p.destination) || Destination.BOTH.equals(p.destination))
                ? "logs and runtime metrics go only to the organization's gateway, and the online destination is not ready (no gateway address or no SDK credential): nothing is sent"
                : "logs and runtime metrics go only to the organization's gateway: nothing is sent with destination local (use destination online or both)");
      }
      if (SERVERLESS_OFF.equals(ms)) {
        String marker = "";
        for (String m : CollectorSettings.SERVERLESS_MARKERS) {
          String v = Env.snapshot().get(m);
          if (v != null && !v.isBlank()) {
            marker = m;
            break;
          }
        }
        note(
            "SUPERBASED_METRICS=runtime is off in a serverless runtime ("
                + marker
                + " is set): pass metrics(\"runtime\") in code to keep runtime metrics there");
      }

      ApmSeam.Addon addon = null;
      boolean needAddon = ON.equals(ms) || (ON.equals(ls) && (present("ch.qos.logback.classic.Logger") || present("org.apache.logging.log4j.core.LoggerContext")));
      if (needAddon) {
        Supplier<ApmSeam.Addon> loader = addonLoader;
        addon = loader == null ? null : loader.get();
        if (addon == null) {
          List<String> what = new ArrayList<>();
          if (ON.equals(ms)) {
            what.add("runtime metrics");
            ms = ADDON_MISSING;
          }
          if (ON.equals(ls) && present("ch.qos.logback.classic.Logger")) {
            what.add("Logback logs");
          }
          if (ON.equals(ls) && present("org.apache.logging.log4j.core.LoggerContext")) {
            what.add("Log4j2 logs");
          }
          note(String.join(" and ", what) + " need the add-on: " + ApmSeam.INSTALL);
        }
      }

      Resource resource = resource(s, identity);
      String gateway = p == null ? "" : p.gatewayUrl;
      configureLogs(cs, s, o, target, gateway, ls, resource, addon, shutdownTimeout);
      configureMetrics(cs, target, gateway, ms, resource, addon, shutdownTimeout);
      logsState = ls;
      metricsState = ms;
      metricsRefused = false;
      if (target != null && (ON.equals(ls) || ON.equals(ms))) {
        startWhoami(p, target, ON.equals(ls), ON.equals(ms));
      } else {
        whoami = CompletableFuture.completedFuture(null);
      }
    }
  }

  private static void configureLogs(
      CollectorSettings cs,
      Settings s,
      InitOptions o,
      Destination.Target target,
      String gateway,
      String state,
      Resource resource,
      ApmSeam.Addon addon,
      Duration shutdownTimeout) {
    LogCollector old = logs;
    if (!ON.equals(state)) {
      stopLogs(shutdownTimeout);
      return;
    }
    String key =
        target.key()
            + ";"
            + cs.logs
            + ";"
            + cs.logFloor
            + ";"
            + cs.logRate
            + ";"
            + cs.logBodyMaxChars
            + ";"
            + cs.logAttributes
            + ";"
            + s.captureContent
            + ";"
            + System.identityHashCode(o.mask)
            + ";"
            + resource.getAttributes();
    if (old != null && key.equals(logsKey) && !LogCollector.SIGNAL_REFUSED.equals(old.state())) {
      UncaughtHook.install(old, shutdownTimeout);
      JulHandler.attach(old);
      return;
    }
    stopLogs(shutdownTimeout);
    LogShape.Rules rules = new LogShape.Rules(s.captureContent, o.mask, cs.logBodyMaxChars, cs.logAttributes);
    String url = gateway + LogCollector.LOGS_PATH;
    LogCollector c = new LogCollector(cs, rules, resource, LogCollector.httpSink(url, target.headers, target.timeout), null, null);
    c.start();
    logs = c;
    logsKey = key;
    JulHandler.attach(c);
    UncaughtHook.install(c, shutdownTimeout);
    if (addon != null) {
      try {
        bridges = addon.startLogBridges(new Bridge(c));
      } catch (RuntimeException | LinkageError e) {
        bridges = null;
        warnLine("the add-on's log appenders did not start: " + e);
      }
    }
  }

  private static boolean stopLogs(Duration timeout) {
    ApmSeam.Handle b = bridges;
    bridges = null;
    if (b != null) {
      try {
        b.close(timeout);
      } catch (RuntimeException | LinkageError e) {
        // stopping never fails init
      }
    }
    JulHandler.detach();
    UncaughtHook.uninstall();
    LogCollector c = logs;
    logs = null;
    logsKey = null;
    return c == null || c.shutdown(timeout);
  }

  private static void configureMetrics(
      CollectorSettings cs,
      Destination.Target target,
      String gateway,
      String state,
      Resource resource,
      ApmSeam.Addon addon,
      Duration timeout) {
    if (!ON.equals(state)) {
      stopMetrics(timeout);
      return;
    }
    String key = target.key() + ";" + cs.metricsIntervalMs + ";" + resource.getAttributes();
    if (metrics != null && key.equals(metricsKey)) {
      return;
    }
    stopMetrics(timeout);
    String url = gateway + METRICS_PATH;
    MetricsSender sender = new MetricsSender(url, target.headers, target.timeout);
    try {
      metrics = addon.startMetrics(resource, cs.metricsInterval(), sender);
      metricsSender = sender;
      metricsKey = key;
    } catch (RuntimeException | LinkageError e) {
      metrics = null;
      warnLine("the add-on's runtime metrics did not start: " + e);
    }
  }

  private static void stopMetrics(Duration timeout) {
    ApmSeam.Handle m = metrics;
    metrics = null;
    metricsSender = null;
    metricsKey = null;
    if (m != null) {
      try {
        m.close(timeout);
      } catch (RuntimeException | LinkageError e) {
        // stopping never fails init
      }
    }
  }

  // --- whoami ---------------------------------------------------------------------------------

  private static void startWhoami(Destination.Plan p, Destination.Target target, boolean logsOn, boolean metricsOn) {
    String url = p.gatewayUrl + WHOAMI_PATH;
    Map<String, String> headers = new LinkedHashMap<>(p.onlineHeaders());
    Duration timeout = target.timeout;
    LogCollector c = logs;
    whoami =
        CompletableFuture.runAsync(
            () -> {
              Http.Response r = Http.request("GET", url, null, headers, timeout);
              if (r.status != 200) {
                return;
              }
              Map<String, Object> body = r.object();
              if (body == null) {
                return;
              }
              synchronized (LOCK) {
                if (logsOn && c != null && c == logs && refuses(body, "can_send_logs", "logs")) {
                  c.refuse();
                  refusedWarning("logs", "whoami says this key or organization does not send logs");
                }
                if (metricsOn && metricsSender != null && refuses(body, "can_send_metrics", "metrics")) {
                  metricsRefused = true;
                  refusedWarning("metrics", "whoami says this key or organization does not send metrics");
                }
              }
            },
            Export.EXPORT_EXECUTOR);
  }

  /** app.{@code appField} false, or org_signals.{@code signal} false. A missing field refuses nothing. */
  static boolean refuses(Map<String, Object> body, String appField, String signal) {
    Object app = body.get("app");
    if (app instanceof Map && Boolean.FALSE.equals(((Map<?, ?>) app).get(appField))) {
      return true;
    }
    Object org = body.get("org_signals");
    return org instanceof Map && Boolean.FALSE.equals(((Map<?, ?>) org).get(signal));
  }

  /** Wait for the whoami answer (tests). */
  static void awaitWhoami(Duration timeout) {
    try {
      whoami.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (Exception e) {
      // no answer: the collectors stay as they are
    }
  }

  // --- the metrics exporter -------------------------------------------------------------------

  /** The core's OTLP/HTTP metrics exporter: cumulative temporality, refusals handled. */
  static final class MetricsSender implements MetricExporter {
    private final String url;
    private final Map<String, String> headers;
    private final Duration timeout;

    MetricsSender(String url, Map<String, String> headers, Duration timeout) {
      this.url = url;
      Map<String, String> h = new LinkedHashMap<>(headers);
      h.put("Content-Type", "application/x-protobuf");
      h.put("User-Agent", Http.USER_AGENT);
      this.headers = h;
      this.timeout = timeout;
    }

    String url() {
      return url;
    }

    @Override
    public AggregationTemporality getAggregationTemporality(InstrumentType instrumentType) {
      return AggregationTemporality.CUMULATIVE;
    }

    @Override
    public CompletableResultCode export(Collection<MetricData> metrics) {
      if (metricsRefused || metrics.isEmpty()) {
        return CompletableResultCode.ofSuccess();
      }
      java.util.function.Consumer<Collection<MetricData>> t = metricsTap;
      if (t != null) {
        t.accept(metrics);
      }
      byte[] body;
      try {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        MetricsRequestMarshaler.create(metrics).writeBinaryTo(out);
        body = out.toByteArray();
      } catch (IOException | RuntimeException e) {
        STATS.metricsFailedExports.incrementAndGet();
        return CompletableResultCode.ofFailure();
      }
      boolean[] ok = {false};
      Export.markedExport(
          () -> {
            try {
              Http.Raw raw = Http.send(new Http.Call("POST", url, headers, body, timeout, Http.isLoopbackUrl(url)));
              if (raw.status >= 200 && raw.status < 300) {
                STATS.metricsExports.incrementAndGet();
                ok[0] = true;
                return;
              }
              Object parsed = null;
              if (raw.body != null && raw.body.length > 0) {
                try {
                  parsed = Json.parse(new String(raw.body, java.nio.charset.StandardCharsets.UTF_8));
                } catch (IllegalArgumentException e) {
                  parsed = null;
                }
              }
              PlanRefusalException r =
                  raw.status == 403 || raw.status == 429 ? PlanRefusalException.parse(raw.status, parsed, raw.headers) : null;
              if (r != null) {
                PlanRefusalException.note(r, "metrics export");
              } else if (raw.status == 403) {
                metricsRefused = true;
                refusedWarning("metrics", "the gateway refused metrics (HTTP 403)");
              } else {
                Export.STATS.noteError("metrics export: HTTP " + raw.status);
              }
              STATS.metricsFailedExports.incrementAndGet();
            } catch (InterruptedException e) {
              Thread.currentThread().interrupt();
              STATS.metricsFailedExports.incrementAndGet();
            } catch (IOException | RuntimeException e) {
              Export.STATS.noteError("metrics export: " + e);
              STATS.metricsFailedExports.incrementAndGet();
            }
          });
      return ok[0] ? CompletableResultCode.ofSuccess() : CompletableResultCode.ofFailure();
    }

    @Override
    public CompletableResultCode flush() {
      return CompletableResultCode.ofSuccess();
    }

    @Override
    public CompletableResultCode shutdown() {
      return CompletableResultCode.ofSuccess();
    }
  }

  // --- the log bridge the add-on's appenders see ----------------------------------------------

  /** What the add-on's appenders see of one collector. */
  private static final class Bridge implements ApmSeam.LogBridge {
    private final LogCollector c;
    private final OpenTelemetry otel;

    Bridge(LogCollector c) {
      this.c = c;
      LoggerProvider lp = c.loggerProvider();
      this.otel =
          new OpenTelemetry() {
            @Override
            public TracerProvider getTracerProvider() {
              return TracerProvider.noop();
            }

            @Override
            public ContextPropagators getPropagators() {
              return ContextPropagators.noop();
            }

            @Override
            public LoggerProvider getLogsBridge() {
              return lp == null ? LoggerProvider.noop() : lp;
            }
          };
    }

    @Override
    public OpenTelemetry openTelemetry() {
      return otel;
    }

    @Override
    public boolean wants(String loggerName, int severityNumber) {
      if (LogRules.selfLogger(loggerName == null ? "" : loggerName) || LogRules.inExport()) {
        c.countSelf();
        return false;
      }
      return c.wants(severityNumber, Span.current().getSpanContext());
    }

    @Override
    public void withTemplate(String template, Runnable emit) {
      String was = LogCollector.TEMPLATE.get();
      LogCollector.TEMPLATE.set(template);
      try {
        emit.run();
      } finally {
        if (was == null) {
          LogCollector.TEMPLATE.remove();
        } else {
          LogCollector.TEMPLATE.set(was);
        }
      }
    }

    @Override
    public boolean logAttributes() {
      return c.cs.logAttributes;
    }
  }

  // --- flush, shutdown, diagnostics -----------------------------------------------------------

  /** Flush the logs queue and the metrics reader, bounded by {@code timeout}. */
  static boolean flush(Duration timeout) {
    boolean ok = true;
    LogCollector c = logs;
    if (c != null) {
      ok = c.flush(timeout);
    }
    ApmSeam.Handle m = metrics;
    if (m != null) {
      try {
        ok &= m.flush(timeout);
      } catch (RuntimeException | LinkageError e) {
        ok = false;
      }
    }
    return ok;
  }

  /** Stop every collector (the summary goes out once more when counts are pending). */
  static boolean shutdown(Duration timeout) {
    synchronized (LOCK) {
      boolean ok = stopLogs(timeout);
      stopMetrics(timeout);
      logsState = OFF;
      metricsState = OFF;
      return ok;
    }
  }

  /** The state of the logs collector now (the live one when running). */
  static String logsState() {
    LogCollector c = logs;
    if (c != null) {
      return c.state();
    }
    return logsState;
  }

  static String metricsState() {
    if (ON.equals(metricsState) && metricsRefused) {
      return SIGNAL_REFUSED;
    }
    return metricsState;
  }

  static LogCollector logCollector() {
    return logs;
  }

  static ApmSeam.Handle metricsHandle() {
    return metrics;
  }

  static MetricsSender metricsSender() {
    return metricsSender;
  }

  /** The keys diagnostics() adds (section diagnostics). */
  static Map<String, Object> snapshot() {
    CollectorSettings cs = settings;
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("logs", cs.logs);
    out.put("logs_source", cs.logsSource);
    out.put("log_floor", cs.logFloor);
    out.put("metrics", cs.metrics);
    out.put("metrics_source", cs.metricsSource);
    String ls = logsState();
    Map<String, Object> states = new LinkedHashMap<>();
    states.put("logs", ls);
    states.put("exceptions", ls);
    states.put("metrics", metricsState());
    out.put("collectors", states);
    out.put("logs_exported", STATS.logsExported.get());
    Map<String, Object> dropped = new LinkedHashMap<>();
    dropped.put("rate_cap", STATS.rateCap.get());
    dropped.put("duplicate", STATS.duplicate.get());
    dropped.put("queue_full", STATS.queueFull.get());
    dropped.put("paused", STATS.paused.get());
    dropped.put("self", STATS.self.get());
    out.put("logs_dropped", dropped);
    out.put("logs_failed_exports", STATS.logsFailedExports.get());
    out.put("metrics_exports", STATS.metricsExports.get());
    out.put("metrics_failed_exports", STATS.metricsFailedExports.get());
    return out;
  }

  static void resetForTests() {
    synchronized (LOCK) {
      stopLogs(Duration.ofSeconds(2));
      stopMetrics(Duration.ofSeconds(2));
      settings = CollectorSettings.defaults();
      logsState = OFF;
      metricsState = OFF;
      metricsRefused = false;
      whoami = CompletableFuture.completedFuture(null);
      addonLoader = Collectors::loadAddon;
      STATS.reset();
      synchronized (NOTES) {
        NOTES.clear();
        WARNINGS.clear();
      }
      synchronized (LOGGED) {
        LOGGED.clear();
      }
      LogCollector.tap = null;
      metricsTap = null;
      LogCollector.retryBackoffMs = 1_000;
    }
  }

  /** Lower-case, trimmed (a small helper for the runner's state names). */
  static String norm(String s) {
    return Objects.requireNonNullElse(s, "").strip().toLowerCase(Locale.ROOT);
  }
}
