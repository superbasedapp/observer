package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import app.superbased.sdk.apm.Apm;
import app.superbased.sdk.apm.Mapping;
import ch.qos.logback.classic.LoggerContext;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.logs.data.LogRecordData;
import io.opentelemetry.sdk.metrics.InstrumentType;
import io.opentelemetry.sdk.metrics.data.AggregationTemporality;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.metrics.data.MetricDataType;
import io.opentelemetry.sdk.metrics.data.PointData;
import io.opentelemetry.sdk.metrics.export.MetricExporter;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.common.CompletableResultCode;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.config.Configurator;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

/**
 * The add-on's part of sdk/contract/collector-cases.json: section
 * runtime_metrics and the Logback and Log4j2 rows of level_mapping, run
 * against the real add-on, with real Logback and Log4j2. The core's runner
 * (sdk/java CollectorCasesTest) runs every other section.
 */
@SuppressWarnings("unchecked")
class CollectorCasesTest extends ApmTestBase {
  /** The sections this runner owns. */
  static final Set<String> SECTIONS = Set.of("runtime_metrics", "level_mapping");

  /** The server's JVM frame rule (internal/orgserver/obslog). */
  static final Pattern JVM_FRAME =
      Pattern.compile("^\\s*at ([\\w$.<>/]+)\\(([\\w$-]+\\.(?:java|kt|scala|groovy|clj)|Native Method|Unknown Source)(?::(\\d+))?\\)\\s*$");

  @Test
  void every_section_has_a_runner() {
    Set<String> runners = new TreeSet<>();
    for (Method m : CollectorCasesTest.class.getDeclaredMethods()) {
      if (SECTIONS.contains(m.getName()) && m.isAnnotationPresent(Test.class)) {
        runners.add(m.getName());
      }
    }
    assertEquals(new TreeSet<>(SECTIONS), runners);
    for (String s : SECTIONS) {
      assertTrue(namesJava(section(s).get("sdks")), s + " names Java");
    }
  }

  // --- level mapping --------------------------------------------------------------------------

  /** Log {@code message} through {@code logger} ("logback" or "log4j2") at {@code level}. */
  static void logAt(String logger, String name, String level, String message) {
    if ("logback".equals(logger)) {
      LoggerFactory.getLogger(name).atLevel(org.slf4j.event.Level.valueOf(level)).log(message);
    } else {
      LogManager.getLogger(name).log(org.apache.logging.log4j.Level.getLevel(level), message);
    }
  }

  @Test
  void level_mapping() {
    Superbased.init(online(InitOptions.builder().logs("all").logLevel("TRACE")).build());
    Map<String, Map<String, Object>> rows = new LinkedHashMap<>();
    for (Object o : list(section("level_mapping").get("rows"))) {
      Map<String, Object> r = map(o);
      if (!"java".equals(r.get("sdk")) || "jul".equals(r.get("logger"))) {
        continue; // JUL rows run in the core
      }
      String msg = "level row " + rows.size();
      rows.put(msg, r);
      logAt((String) r.get("logger"), "com.acme." + r.get("logger"), (String) r.get("level"), msg);
    }
    assertEquals(3, rows.size(), "the Logback and Log4j2 rows");
    assertTrue(Superbased.flush());
    for (Map.Entry<String, Map<String, Object>> e : rows.entrySet()) {
      Map<String, Object> r = e.getValue();
      LogRecordData rec = only("com.acme." + r.get("logger"), e.getKey());
      assertEquals(num(r.get("severity")), rec.getSeverity().getSeverityNumber(), String.valueOf(r));
      assertEquals(r.get("severity_text"), rec.getSeverityText(), String.valueOf(r));
    }
  }

  /** The early check reads every level as the upstream appender maps it. */
  @Test
  void the_early_check_maps_levels_as_the_appenders_do() {
    Superbased.init(online(InitOptions.builder().logs("all").logLevel("TRACE")).build());
    Map<String, Integer> want = new LinkedHashMap<>();
    for (String lv : List.of("TRACE", "DEBUG", "INFO", "WARN", "ERROR")) {
      String msg = "logback " + lv;
      LoggerFactory.getLogger("com.acme.map").atLevel(org.slf4j.event.Level.valueOf(lv)).log(msg);
      want.put(msg, Mapping.logback(ch.qos.logback.classic.Level.toLevel(lv)));
    }
    for (String lv : List.of("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL")) {
      String msg = "log4j2 " + lv;
      LogManager.getLogger("com.acme.map").log(org.apache.logging.log4j.Level.getLevel(lv), msg);
      want.put(msg, Mapping.log4j2(org.apache.logging.log4j.Level.getLevel(lv)));
    }
    assertTrue(Superbased.flush());
    for (Map.Entry<String, Integer> e : want.entrySet()) {
      assertEquals((long) e.getValue(), only("com.acme.map", e.getKey()).getSeverity().getSeverityNumber(), e.getKey());
    }
  }

  // --- Logback and Log4j2 records -------------------------------------------------------------

  @Test
  void logback_records_reach_the_gateway() {
    Superbased.init(online(InitOptions.builder().logs("trace")).build());
    org.slf4j.Logger lg = LoggerFactory.getLogger("com.acme.checkout");
    lg.info("outside a trace");
    String traceId;
    try (SbSpan s = Superbased.span("checkout").start()) {
      traceId = s.traceId();
      lg.info("order {} placed", "o-1");
    }
    lg.error("payment failed for {}", "o-2", new IllegalStateException("card declined"));
    assertTrue(Superbased.flush());
    List<LogRecordData> recs = from("com.acme.checkout");
    assertEquals(2, recs.size(), String.valueOf(recs));
    LogRecordData info = recs.get(0);
    assertEquals("order o-1 placed", body(info));
    assertEquals(9, info.getSeverity().getSeverityNumber());
    assertEquals("INFO", info.getSeverityText());
    assertEquals(traceId, info.getSpanContext().getTraceId());
    assertException(recs.get(1), "payment failed for o-2", "card declined");
    assertTrue(calls.stream().anyMatch(c -> c.url.equals(GATEWAY + "/v1/logs")));
  }

  @Test
  void log4j2_records_reach_the_gateway() {
    Superbased.init(online(InitOptions.builder().logs("trace")).build());
    org.apache.logging.log4j.Logger lg = LogManager.getLogger("com.acme.ledger");
    lg.info("outside a trace");
    String traceId;
    try (SbSpan s = Superbased.span("ledger").start()) {
      traceId = s.traceId();
      lg.info("entry {} posted", "e-1");
    }
    lg.error("posting failed for {}", "e-2", new IllegalStateException("ledger closed"));
    assertTrue(Superbased.flush());
    List<LogRecordData> recs = from("com.acme.ledger");
    assertEquals(2, recs.size(), String.valueOf(recs));
    assertEquals("entry e-1 posted", body(recs.get(0)));
    assertEquals(traceId, recs.get(0).getSpanContext().getTraceId());
    assertException(recs.get(1), "posting failed for e-2", "ledger closed");
  }

  /** Outside any span the Log4j2 appender works without the context-data jar the add-on leaves out. */
  @Test
  void log4j2_needs_no_context_data_jar() {
    assertThrows(
        ClassNotFoundException.class,
        () -> Class.forName("io.opentelemetry.instrumentation.log4j.contextdata.v2_17.internal.ContextDataKeys"));
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    LogManager.getLogger("com.acme.root").error("no span here");
    assertTrue(Superbased.flush());
    LogRecordData r = only("com.acme.root", "no span here");
    assertFalse(r.getSpanContext().isValid());
  }

  void assertException(LogRecordData r, String body, String message) {
    assertEquals(body, body(r));
    assertEquals(17, r.getSeverity().getSeverityNumber());
    assertEquals("java.lang.IllegalStateException", attr(r, "exception.type"));
    assertEquals(message, attr(r, "exception.message"));
    String stack = attr(r, "exception.stacktrace");
    assertTrue(stack.startsWith("java.lang.IllegalStateException: " + message + "\n"), stack);
    String first = stack.lines().filter(l -> l.strip().startsWith("at ")).findFirst().orElse("");
    assertTrue(JVM_FRAME.matcher(first).matches(), "the server reads the top frame: " + first);
    assertTrue(first.contains("CollectorCasesTest"), first);
    // The code location, in either spelling (the server reads both).
    String fn = attr(r, "code.function.name") != null ? attr(r, "code.function.name") : attr(r, "code.function");
    assertNotNull(fn, String.valueOf(r.getAttributes()));
    assertTrue(fn.contains("records_reach_the_gateway"), fn);
    List<Object> allowed = list(section("log_record").get("allowed_attributes"));
    r.getAttributes().forEach((k, v) -> assertTrue(allowed.contains(k.getKey()), k.getKey()));
  }

  @Test
  void the_duplicate_check_uses_the_template() {
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    org.slf4j.Logger lb = LoggerFactory.getLogger("com.acme.dup");
    org.apache.logging.log4j.Logger l4 = LogManager.getLogger("com.acme.dup4");
    for (int i = 0; i < 3; i++) {
      lb.error("retry {} failed", i);
      l4.error("retry {} failed", i);
    }
    assertTrue(Superbased.flush());
    assertEquals(1, from("com.acme.dup").size());
    assertEquals(1, from("com.acme.dup4").size());
    assertEquals(4L, num(map(Superbased.diagnostics().get("logs_dropped")).get("duplicate")));
  }

  /** Ruling L-495 7: 20 traces in one minute each send the same line, through both appenders. */
  @Test
  void twenty_traces_in_one_minute_each_arrive() {
    Superbased.init(online(InitOptions.builder().logs("trace")).build());
    org.slf4j.Logger lb = LoggerFactory.getLogger("com.acme.l495lb");
    org.apache.logging.log4j.Logger l4 = LogManager.getLogger("com.acme.l495l4");
    for (int i = 0; i < 20; i++) {
      try (SbSpan s = Superbased.span("question").start()) {
        IllegalStateException e = new IllegalStateException("no row " + i);
        lb.info("question received");
        lb.error("lookup failed", e);
        l4.info("question received");
        l4.error("lookup failed", e);
      }
    }
    assertTrue(Superbased.flush());
    for (String scope : List.of("com.acme.l495lb", "com.acme.l495l4")) {
      Set<String> infos = new TreeSet<>();
      Set<String> errors = new TreeSet<>();
      for (LogRecordData r : from(scope)) {
        assertTrue(r.getSpanContext().isValid(), scope + ": in its trace");
        (r.getSeverity().getSeverityNumber() >= 17 ? errors : infos).add(r.getSpanContext().getTraceId());
      }
      assertEquals(20, infos.size(), scope + ": the same INFO line once per trace");
      assertEquals(20, errors.size(), scope + ": the same exception once per trace");
    }
    assertEquals(0L, num(map(Superbased.diagnostics().get("logs_dropped")).get("duplicate")));
    assertEquals(0, from(LogRules.SUMMARY_SCOPE).size(), "nothing dropped, no summary");
  }

  @Test
  void extras_only_with_log_attributes() {
    for (boolean on : new boolean[] {false, true}) {
      Superbased.init(online(InitOptions.builder().logs("errors").logAttributes(on)).build());
      MDC.put("tenant", "t-9");
      org.apache.logging.log4j.ThreadContext.put("region", "eu");
      try {
        LoggerFactory.getLogger("com.acme.mdc").error("with mdc " + on);
        LogManager.getLogger("com.acme.ctx").error("with context " + on);
      } finally {
        MDC.remove("tenant");
        org.apache.logging.log4j.ThreadContext.remove("region");
      }
      assertTrue(Superbased.flush());
      LogRecordData lb = only("com.acme.mdc", "with mdc " + on);
      LogRecordData l4 = only("com.acme.ctx", "with context " + on);
      if (on) {
        assertEquals("t-9", attr(lb, "tenant"));
        assertEquals("eu", attr(l4, "region"));
      } else {
        assertNull(attr(lb, "tenant"));
        assertNull(attr(l4, "region"));
      }
      Superbased.shutdown();
      sent.clear();
    }
  }

  /** capture_content off wins over log_attributes, and the stack carries no message (ruling L-494). */
  @Test
  void content_off_sends_no_mdc_and_no_message() {
    String s = "SENTINEL-4242";
    Superbased.init(online(InitOptions.builder().logs("errors").captureContent(false).logAttributes(true)).build());
    MDC.put("tenant", "t-" + s);
    org.apache.logging.log4j.ThreadContext.put("region", "eu-" + s);
    try {
      IllegalStateException e = new IllegalStateException("card\n\tat com.acme.Fake.fake(" + s + ".java:1)\nend", new java.io.IOException("reset " + s));
      LoggerFactory.getLogger("com.acme.off").error("payment failed for {}", s, e);
      LogManager.getLogger("com.acme.off4").error("posting failed for {}", s, e);
    } finally {
      MDC.remove("tenant");
      org.apache.logging.log4j.ThreadContext.remove("region");
    }
    assertTrue(Superbased.flush());
    List<Object> allowed = list(section("log_record").get("allowed_attributes"));
    for (String scope : new String[] {"com.acme.off", "com.acme.off4"}) {
      List<LogRecordData> recs = from(scope);
      assertEquals(1, recs.size(), scope);
      LogRecordData r = recs.get(0);
      assertNull(body(r), scope);
      assertNull(attr(r, "exception.message"), scope);
      assertEquals("java.lang.IllegalStateException", attr(r, "exception.type"), scope);
      r.getAttributes().forEach((k, v) -> {
        assertTrue(allowed.contains(k.getKey()), scope + ": extra " + k.getKey());
        assertFalse(String.valueOf(v).contains(s), scope + ": " + k.getKey() + " = " + v);
      });
      String stack = attr(r, "exception.stacktrace");
      assertTrue(stack.startsWith("java.lang.IllegalStateException\n\tat "), stack);
      String first = stack.lines().filter(l -> l.strip().startsWith("at ")).findFirst().orElse("");
      assertTrue(JVM_FRAME.matcher(first).matches() && first.contains("CollectorCasesTest"), first);
    }
  }

  @Test
  void the_self_loop_guard_covers_both_appenders() {
    Superbased.init(online(InitOptions.builder().logs("all").logLevel("TRACE")).build());
    LoggerFactory.getLogger("io.opentelemetry.exporter").error("upstream says");
    LoggerFactory.getLogger("app.superbased.sdk.Export").error("sdk says");
    LogManager.getLogger("io.opentelemetry.sdk").error("upstream says");
    LogManager.getLogger("app.superbased.sdk").error("sdk says");
    LoggerFactory.getLogger("io.opentelemetryx").error("not ours");
    assertTrue(Superbased.flush());
    assertEquals(4L, num(map(Superbased.diagnostics().get("logs_dropped")).get("self")));
    assertTrue(from("io.opentelemetry.exporter").isEmpty());
    assertTrue(from("app.superbased.sdk").isEmpty());
    assertEquals(1, from("io.opentelemetryx").size());
  }

  @Test
  void a_logback_reset_keeps_the_appender() throws Exception {
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    LoggerContext ctx = (LoggerContext) LoggerFactory.getILoggerFactory();
    ctx.reset(); // what a reconfiguration (Spring Boot at start) does first
    ch.qos.logback.classic.Logger root = ctx.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    root.setLevel(ch.qos.logback.classic.Level.TRACE);
    assertNotNull(root.getAppender(Mapping.appenderName()));
    LoggerFactory.getLogger("com.acme.reset").error("after the reset");
    assertTrue(Superbased.flush());
    only("com.acme.reset", "after the reset");
    Superbased.shutdown();
    assertNull(root.getAppender(Mapping.appenderName()), "shutdown detaches it");
    ctx.reset();
    assertNull(root.getAppender(Mapping.appenderName()), "and a later reset does not bring it back");
    new ch.qos.logback.classic.util.ContextInitializer(ctx).autoConfig();
  }

  @Test
  void a_log4j2_reconfiguration_keeps_the_appender() {
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    org.apache.logging.log4j.core.LoggerContext ctx = (org.apache.logging.log4j.core.LoggerContext) LogManager.getContext(false);
    ctx.reconfigure();
    assertTrue(ctx.getConfiguration().getRootLogger().getAppenders().containsKey(Mapping.appenderName()));
    LogManager.getLogger("com.acme.reconf").error("after the reconfiguration");
    assertTrue(Superbased.flush());
    only("com.acme.reconf", "after the reconfiguration");
    Superbased.shutdown();
    assertFalse(ctx.getConfiguration().getRootLogger().getAppenders().containsKey(Mapping.appenderName()));
    ctx.reconfigure();
    assertFalse(ctx.getConfiguration().getRootLogger().getAppenders().containsKey(Mapping.appenderName()));
    Configurator.setRootLevel(org.apache.logging.log4j.Level.ALL);
  }

  @Test
  void logs_off_attaches_nothing() {
    Superbased.init(online(InitOptions.builder()).build());
    LoggerContext ctx = (LoggerContext) LoggerFactory.getILoggerFactory();
    assertNull(ctx.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME).getAppender(Mapping.appenderName()));
    org.apache.logging.log4j.core.LoggerContext l4 = (org.apache.logging.log4j.core.LoggerContext) LogManager.getContext(false);
    assertFalse(l4.getConfiguration().getRootLogger().getAppenders().containsKey(Mapping.appenderName()));
    LoggerFactory.getLogger("com.acme.off").error("not sent");
    assertTrue(Superbased.flush());
    assertTrue(sent.isEmpty());
  }

  @Test
  void the_addon_is_found_and_no_note_is_written() {
    Superbased.init(online(InitOptions.builder().logs("errors").metrics("runtime")).build());
    Map<String, Object> states = map(Superbased.diagnostics().get("collectors"));
    assertEquals("on", states.get("logs"));
    assertEquals("on", states.get("metrics"));
    assertTrue(Collectors.notes().stream().noneMatch(n -> n.contains(ApmSeam.INSTALL)), String.valueOf(Collectors.notes()));
  }

  /**
   * An app with neither Logback nor Log4j2: the add-on loads, starts no
   * appender and its runtime metrics still run (no class from either library
   * is ever linked).
   */
  @Test
  void without_logback_or_log4j2_the_addon_still_works() throws Exception {
    String cp = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
    List<java.net.URL> urls = new ArrayList<>();
    for (String e : cp.split(java.io.File.pathSeparator)) {
      String n = Path.of(e).getFileName().toString();
      if (!n.startsWith("logback-") && !n.startsWith("log4j-") && !n.startsWith("slf4j-")) {
        urls.add(Path.of(e).toUri().toURL());
      }
    }
    ClassLoader was = Thread.currentThread().getContextClassLoader();
    try (java.net.URLClassLoader cl = new java.net.URLClassLoader(urls.toArray(new java.net.URL[0]), ClassLoader.getPlatformClassLoader())) {
      // OpenTelemetry finds its context storage through the context loader.
      Thread.currentThread().setContextClassLoader(cl);
      assertThrows(ClassNotFoundException.class, () -> Class.forName("ch.qos.logback.classic.LoggerContext", false, cl));
      assertThrows(ClassNotFoundException.class, () -> Class.forName("org.apache.logging.log4j.LogManager", false, cl));
      Class<?> apm = Class.forName(ApmSeam.ADDON_CLASS, true, cl);
      Object addon = apm.getDeclaredConstructor().newInstance();
      Class<?> bridgeType = Class.forName(ApmSeam.class.getName() + "$LogBridge", true, cl);
      Class<?> handleType = Class.forName(ApmSeam.class.getName() + "$Handle", true, cl);
      Object noop = Class.forName("io.opentelemetry.api.OpenTelemetry", true, cl).getMethod("noop").invoke(null);
      Object bridge =
          java.lang.reflect.Proxy.newProxyInstance(
              cl,
              new Class<?>[] {bridgeType},
              (proxy, m, args) -> {
                switch (m.getName()) {
                  case "openTelemetry":
                    return noop;
                  case "wants":
                  case "logAttributes":
                    return false;
                  default:
                    return null;
                }
              });
      Object bridges = apm.getMethod("startLogBridges", bridgeType).invoke(addon, bridge);
      assertEquals(List.of(), handleType.getMethod("names").invoke(bridges));
      handleType.getMethod("close", Duration.class).invoke(bridges, Duration.ofSeconds(1));

      Class<?> resource = Class.forName("io.opentelemetry.sdk.resources.Resource", true, cl);
      Class<?> exporterType = Class.forName("io.opentelemetry.sdk.metrics.export.MetricExporter", true, cl);
      Class<?> memory = Class.forName("io.opentelemetry.sdk.testing.exporter.InMemoryMetricExporter", true, cl);
      Object exporter = memory.getMethod("create").invoke(null);
      Object metrics =
          apm.getMethod("startMetrics", resource, Duration.class, exporterType)
              .invoke(addon, resource.getMethod("getDefault").invoke(null), Duration.ofMinutes(1), exporter);
      try {
        assertTrue((Boolean) handleType.getMethod("flush", Duration.class).invoke(metrics, Duration.ofSeconds(5)));
        assertFalse(((List<?>) memory.getMethod("getFinishedMetricItems").invoke(exporter)).isEmpty());
      } finally {
        // Always: an open reader leaves a GC listener on the JVM.
        handleType.getMethod("close", Duration.class).invoke(metrics, Duration.ofSeconds(2));
      }
    } finally {
      Thread.currentThread().setContextClassLoader(was);
    }
  }

  // --- runtime metrics ------------------------------------------------------------------------

  @Test
  void runtime_metrics() throws Exception {
    Map<String, Object> sec = section("runtime_metrics");
    List<Object> emits = list(map(sec.get("emits")).get("java"));
    Map<String, Map<String, Object>> rows = new LinkedHashMap<>();
    for (Object o : emits) {
      rows.put((String) map(o).get("metric"), map(o));
    }
    assertEquals(new TreeSet<>(rows.keySet()), new TreeSet<>(Apm.METRICS), "the add-on exports exactly emits.java");

    Env.set("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "delta");
    Env.set("OTEL_RESOURCE_ATTRIBUTES", "process.command_line=java -Dpassword=x,deployment.environment=prod");
    Superbased.init(online(InitOptions.builder().metrics("runtime")).build());
    assertEquals("on", map(Superbased.diagnostics().get("collectors")).get("metrics"));

    // jvm.gc.duration has a point only after a collection, and the CPU
    // utilisation only after a first reading: flush until all six are in.
    Map<String, MetricData> last = new LinkedHashMap<>();
    long deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
    while (System.nanoTime() < deadline) {
      System.gc();
      Thread.sleep(200);
      assertTrue(Superbased.flush());
      synchronized (metricsSent) {
        for (MetricData m : metricsSent) {
          last.put(m.getName(), m);
        }
      }
      if (last.keySet().containsAll(rows.keySet())) {
        break;
      }
    }
    assertEquals(new TreeSet<>(rows.keySet()), new TreeSet<>(last.keySet()), "every emitted metric and nothing else");

    for (Map.Entry<String, Map<String, Object>> e : rows.entrySet()) {
      MetricData m = last.get(e.getKey());
      Map<String, Object> row = e.getValue();
      assertEquals(row.get("unit"), m.getUnit(), e.getKey());
      assertEquals(row.get("instrument"), instrument(m.getType()), e.getKey());
      Set<String> keys = new HashSet<>();
      for (PointData p : m.getData().getPoints()) {
        p.getAttributes().forEach((k, v) -> keys.add(k.getKey()));
      }
      assertTrue(keys.containsAll(map(row.get("attributes")).keySet()), e.getKey() + " " + keys);
      AggregationTemporality t = temporality(m);
      if (t != null) {
        assertEquals(sec.get("temporality"), t.name().toLowerCase(java.util.Locale.ROOT), e.getKey());
      }
      Resource r = m.getResource();
      assertEquals(Collectors.INSTANCE_ID, r.getAttribute(AttributeKey.stringKey((String) sec.get("instance_attribute"))));
      for (Object f : list(sec.get("forbidden_resource_attributes"))) {
        assertNull(r.getAttribute(AttributeKey.stringKey((String) f)), (String) f);
      }
      assertEquals("prod", r.getAttribute(AttributeKey.stringKey("deployment.environment")));
    }
    assertTrue(calls.stream().anyMatch(c -> "POST".equals(c.method) && c.url.equals(GATEWAY + "/v1/metrics")));
    assertTrue(calls.stream().noneMatch(c -> c.url.contains("/v1/metrics") && !c.url.startsWith(GATEWAY)));
    assertTrue(num(Superbased.diagnostics().get("metrics_exports")) >= 1);
  }

  static String instrument(MetricDataType t) {
    switch (t) {
      case LONG_SUM:
      case DOUBLE_SUM:
        return "sum";
      case LONG_GAUGE:
      case DOUBLE_GAUGE:
        return "gauge";
      case HISTOGRAM:
      case EXPONENTIAL_HISTOGRAM:
        return "histogram";
      default:
        return t.name();
    }
  }

  static AggregationTemporality temporality(MetricData m) {
    switch (m.getType()) {
      case LONG_SUM:
        return m.getLongSumData().getAggregationTemporality();
      case DOUBLE_SUM:
        return m.getDoubleSumData().getAggregationTemporality();
      case HISTOGRAM:
        return m.getHistogramData().getAggregationTemporality();
      default:
        return null;
    }
  }

  /** One export every interval, on the add-on's own reader; JFR never starts. */
  @Test
  void metrics_export_every_interval_and_jfr_stays_off() throws Exception {
    AtomicInteger exports = new AtomicInteger();
    List<String> names = new ArrayList<>();
    MetricExporter counting =
        new MetricExporter() {
          @Override
          public AggregationTemporality getAggregationTemporality(InstrumentType type) {
            return AggregationTemporality.CUMULATIVE;
          }

          @Override
          public CompletableResultCode export(Collection<MetricData> metrics) {
            exports.incrementAndGet();
            synchronized (names) {
              metrics.forEach(m -> names.add(m.getName()));
            }
            return CompletableResultCode.ofSuccess();
          }

          @Override
          public CompletableResultCode flush() {
            return CompletableResultCode.ofSuccess();
          }

          @Override
          public CompletableResultCode shutdown() {
            return CompletableResultCode.ofSuccess();
          }
        };
    ApmSeam.Handle h = new Apm().startMetrics(Resource.getDefault(), Duration.ofMillis(100), counting);
    try {
      long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
      while (exports.get() < 3 && System.nanoTime() < deadline) {
        Thread.sleep(50);
      }
      assertTrue(exports.get() >= 3, "three exports at 100 ms");
      assertEquals(Apm.METRICS, h.names());
      synchronized (names) {
        assertTrue(Apm.METRICS.containsAll(names), String.valueOf(names));
      }
      assertFalse(jdk.jfr.FlightRecorder.isInitialized(), "JFR stays off");
    } finally {
      h.close(Duration.ofSeconds(2));
    }
    int after = exports.get();
    Thread.sleep(300);
    assertTrue(exports.get() <= after + 1, "close stops the reader");
  }

  /** The one record sent from {@code scope} with {@code body}. */
  LogRecordData only(String scope, String body) {
    List<LogRecordData> out = new ArrayList<>();
    for (LogRecordData r : from(scope)) {
      if (body.equals(body(r))) {
        out.add(r);
      }
    }
    assertEquals(1, out.size(), scope + " " + body + " in " + sent);
    return out.get(0);
  }
}
