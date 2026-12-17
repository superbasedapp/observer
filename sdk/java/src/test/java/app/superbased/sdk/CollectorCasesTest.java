package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.TraceFlags;
import io.opentelemetry.api.trace.TraceState;
import io.opentelemetry.sdk.logs.data.LogRecordData;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.export.MetricExporter;
import io.opentelemetry.sdk.metrics.export.PeriodicMetricReader;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ArgumentsSource;

/**
 * Runs the Java sections of sdk/contract/collector-cases.json (logs,
 * uncaught exceptions and runtime metrics). Each test is named like its
 * section; {@link #every_section_has_a_runner} fails when a section that
 * names Java has none. Runtime metrics need the add-on: section
 * runtime_metrics and the Logback and Log4j2 rows run in sdk/java-apm. Here
 * a small stand-in add-on drives the core's state machine and metrics
 * exporter.
 */
@SuppressWarnings("unchecked")
class CollectorCasesTest extends SdkTestBase {
  static final String GATEWAY = "https://gw.example.com";

  /** Sections whose Java runner lives in sdk/java-apm (the add-on's own runner). */
  static final Set<String> APM_SECTIONS = Set.of("runtime_metrics");

  /** Sections with a Java runner outside this class. */
  static final Set<String> ELSEWHERE = Set.of("install_weight");

  // --- harness --------------------------------------------------------------------------------

  /** Every request the SDK sends, answered by {@link #answer}. */
  final List<Http.Call> calls = Collections.synchronizedList(new ArrayList<>());

  volatile java.util.function.Function<Http.Call, Http.Raw> answer = c -> raw(200, Map.of(), Map.of());

  final List<LogRecordData> sent = Collections.synchronizedList(new ArrayList<>());

  Thread.UncaughtExceptionHandler originalHook;

  @BeforeEach
  void harness() {
    originalHook = Thread.getDefaultUncaughtExceptionHandler();
    Http.transport =
        call -> {
          calls.add(call);
          if (call.url.endsWith(Collectors.WHOAMI_PATH) && whoamiError) {
            throw new IOException("connection reset");
          }
          return answer.apply(call);
        };
    LogCollector.tap = sent::addAll;
    LogCollector.retryBackoffMs = 0;
    Collectors.addonLoader = () -> null;
  }

  @AfterEach
  void restoreHook() {
    Superbased.resetForTests();
    Thread.setDefaultUncaughtExceptionHandler(originalHook);
  }

  volatile boolean whoamiError;

  static Http.Raw raw(int status, Map<String, String> headers, Object body) {
    Map<String, String> h = new LinkedHashMap<>();
    for (Map.Entry<String, String> e : headers.entrySet()) {
      h.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
    }
    byte[] b = body == null ? new byte[0] : Json.write(body).getBytes(StandardCharsets.UTF_8);
    return new Http.Raw(status, h, b);
  }

  /** A stand-in add-on: a real meter provider on the core's exporter, no Logback or Log4j2. */
  static final class FakeAddon implements ApmSeam.Addon {
    final AtomicInteger metricStarts = new AtomicInteger();
    final AtomicInteger closes = new AtomicInteger();
    volatile MetricExporter exporter;
    volatile Resource resource;

    @Override
    public ApmSeam.Handle startMetrics(Resource resource, Duration interval, MetricExporter exporter) {
      metricStarts.incrementAndGet();
      this.exporter = exporter;
      this.resource = resource;
      SdkMeterProvider mp =
          SdkMeterProvider.builder()
              .setResource(resource)
              .registerMetricReader(PeriodicMetricReader.builder(exporter).setInterval(interval).build())
              .build();
      Meter m = mp.get("test");
      m.gaugeBuilder("jvm.thread.count").ofLongs().buildWithCallback(o -> o.record(3));
      return new ApmSeam.Handle() {
        @Override
        public List<String> names() {
          return List.of("jvm.thread.count");
        }

        @Override
        public boolean flush(Duration timeout) {
          return mp.forceFlush().join(timeout.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS).isSuccess();
        }

        @Override
        public void close(Duration timeout) {
          closes.incrementAndGet();
          mp.shutdown().join(timeout.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS);
        }
      };
    }

    @Override
    public ApmSeam.Handle startLogBridges(ApmSeam.LogBridge bridge) {
      return new ApmSeam.Handle() {
        @Override
        public List<String> names() {
          return List.of();
        }

        @Override
        public boolean flush(Duration timeout) {
          return true;
        }

        @Override
        public void close(Duration timeout) {}
      };
    }
  }

  static Map<String, Object> section(String name) {
    try {
      return (Map<String, Object>) loadContract("collector-cases.json").get(name);
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  static Map<String, Object> caseOf(String sec, int i) {
    return (Map<String, Object>) ((List<Object>) section(sec).get("cases")).get(i);
  }

  static Map<String, Object> map(Object o) {
    return o == null ? Map.of() : (Map<String, Object>) o;
  }

  static List<Object> list(Object o) {
    return o == null ? List.of() : (List<Object>) o;
  }

  static long num(Object o) {
    return ((Number) o).longValue();
  }

  /** The builder for a case's args (neutral option names). */
  static InitOptions.Builder options(Map<String, Object> args) {
    InitOptions.Builder b = InitOptions.builder();
    for (Map.Entry<String, Object> e : args.entrySet()) {
      Object v = e.getValue();
      switch (e.getKey()) {
        case "logs":
          b.logs((String) v);
          break;
        case "log_level":
          b.logLevel((String) v);
          break;
        case "log_rate":
          b.logRate((int) num(v));
          break;
        case "log_body_max_chars":
          b.logBodyMaxChars((int) num(v));
          break;
        case "log_attributes":
          b.logAttributes((Boolean) v);
          break;
        case "metrics":
          b.metrics((String) v);
          break;
        case "metrics_interval_ms":
          b.metricsInterval(Duration.ofMillis(num(v)));
          break;
        default:
          throw new IllegalArgumentException("no Java option for " + e.getKey());
      }
    }
    return b;
  }

  /** An online destination with a credential; spans go to memory. */
  static InitOptions.Builder online(InitOptions.Builder b) {
    return b.destination("online").orgUrl(GATEWAY).apiKey("ik_1.s").exporter(InMemorySpanExporter.create());
  }

  static Map<String, String> envOf(Object o) {
    Map<String, String> env = new LinkedHashMap<>();
    for (Map.Entry<String, Object> e : map(o).entrySet()) {
      env.put(e.getKey(), (String) e.getValue());
    }
    return env;
  }

  static final SpanContext SAMPLED =
      SpanContext.create("0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331", TraceFlags.getSampled(), TraceState.getDefault());
  static final SpanContext UNSAMPLED =
      SpanContext.create("0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331", TraceFlags.getDefault(), TraceState.getDefault());

  static SpanContext spanOf(Object span) {
    if ("sampled".equals(span)) {
      return SAMPLED;
    }
    if ("unsampled".equals(span)) {
      return UNSAMPLED;
    }
    return SpanContext.getInvalid();
  }

  /** A collector with no worker and no sink: the runner drives the gate. */
  static LogCollector gate(Map<String, Object> args, LogShape.Rules rules, AtomicLong clock) {
    CollectorSettings cs = CollectorSettings.resolve(Map.of(), options(args).build());
    LogShape.Rules r = rules != null ? rules : new LogShape.Rules(true, null, cs.logBodyMaxChars, cs.logAttributes);
    return new LogCollector(cs, r, Resource.getDefault(), null, clock == null ? () -> 0L : clock::get, null);
  }

  static LogShape.In record(String logger, int severity, String template, String message) {
    LogShape.In in = new LogShape.In();
    in.scope = logger;
    in.severity = severity;
    in.severityText = severity >= 17 ? "ERROR" : severity >= 13 ? "WARN" : "INFO";
    in.template = template;
    in.body = message != null ? message : template;
    return in;
  }

  static String repeat(Map<String, Object> spec) {
    return ((String) spec.get("repeat")).repeat((int) num(spec.get("times"))) + (String) spec.getOrDefault("suffix", "");
  }

  static String text(Object v) {
    return v instanceof Map ? repeat(map(v)) : (String) v;
  }

  static String attr(LogRecordData r, String key) {
    Object v = r.getAttributes().get(AttributeKey.stringKey(key));
    return v == null ? null : (String) v;
  }

  static String body(LogRecordData r) {
    return ((LogShape.Record) r).bodyText();
  }

  // --- the guard ------------------------------------------------------------------------------

  @Test
  void every_section_has_a_runner() throws Exception {
    Set<String> sections = new TreeSet<>();
    for (Map.Entry<String, Object> e : loadContract("collector-cases.json").entrySet()) {
      if (!e.getKey().startsWith("_") && namesJava(map(e.getValue()).get("sdks")) && !APM_SECTIONS.contains(e.getKey())) {
        sections.add(e.getKey());
      }
    }
    Set<String> runners = new TreeSet<>(ELSEWHERE);
    for (Method m : CollectorCasesTest.class.getDeclaredMethods()) {
      if (sections.contains(m.getName()) && (m.isAnnotationPresent(Test.class) || m.isAnnotationPresent(ParameterizedTest.class))) {
        runners.add(m.getName());
      }
    }
    assertEquals(sections, runners, "every Java section of collector-cases.json needs a runner");
    for (String s : ELSEWHERE) {
      assertNotNull(InstallWeightTest.class.getDeclaredMethod(s), s + " runs in InstallWeightTest");
    }
  }

  // --- options --------------------------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void options(int i) {
    Map<String, Object> c = caseOf("options", i);
    Map<String, Object> want = map(c.get("want"));
    Map<String, String> env = envOf(c.get("env"));
    if (Boolean.TRUE.equals(want.get("error"))) {
      assertThrows(IllegalArgumentException.class, () -> CollectorSettings.resolve(env, options(map(c.get("args"))).build()));
      for (Map.Entry<String, String> e : env.entrySet()) {
        Env.set(e.getKey(), e.getValue());
      }
      assertThrows(IllegalArgumentException.class, () -> Superbased.init(options(map(c.get("args"))).exporter(InMemorySpanExporter.create()).build()));
      return;
    }
    CollectorSettings s = CollectorSettings.resolve(env, options(map(c.get("args"))).build());
    Map<String, Object> got = new LinkedHashMap<>();
    got.put("logs", s.logs);
    got.put("logs_source", s.logsSource);
    got.put("log_floor", (long) s.logFloor);
    got.put("metrics", s.metrics);
    got.put("metrics_source", s.metricsSource);
    got.put("log_rate", (long) s.logRate);
    got.put("log_burst", (long) s.logBurst);
    got.put("log_body_max_chars", (long) s.logBodyMaxChars);
    got.put("log_attributes", s.logAttributes);
    got.put("metrics_interval_ms", s.metricsIntervalMs);
    for (Map.Entry<String, Object> e : want.entrySet()) {
      if (e.getKey().equals("warnings")) {
        List<Object> names = list(e.getValue());
        assertEquals(names.size(), s.warnings.size(), c.get("name") + ": " + s.warnings);
        for (int k = 0; k < names.size(); k++) {
          assertTrue(s.warnings.get(k).startsWith((String) names.get(k)), s.warnings.get(k));
        }
        continue;
      }
      assertEquals(e.getValue(), got.get(e.getKey()), c.get("name") + ": " + e.getKey());
    }
  }

  // --- log modes ------------------------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void log_modes(int i) {
    Map<String, Object> c = caseOf("log_modes", i);
    Map<String, Object> args = new LinkedHashMap<>();
    args.put("logs", c.get("mode"));
    if (c.containsKey("log_level")) {
      args.put("log_level", c.get("log_level"));
    }
    CollectorSettings cs = CollectorSettings.resolve(Map.of(), options(args).build());
    int sev = (int) num(c.get("severity"));
    SpanContext sc = spanOf(c.get("span"));
    boolean want = "export".equals(c.get("want"));
    assertEquals(want, LogRules.selected(cs.logs, cs.logFloor, sev, sc.isValid() && sc.isSampled()), String.valueOf(c));
    if (!cs.logsOn()) {
      return;
    }
    LogCollector g = gate(args, null, null);
    LogShape.In in = record("app", sev, "t", "m");
    in.spanContext = sc;
    assertEquals(want ? LogCollector.Outcome.QUEUED : LogCollector.Outcome.SKIP, g.offer(in, 0), String.valueOf(c));
    if (want) {
      assertEquals(sev, g.queued().get(0).getSeverity().getSeverityNumber(), "exported as sent");
    }
  }

  // --- level mapping (JUL here; Logback and Log4j2 in sdk/java-apm) ---------------------------

  @Test
  void level_mapping() {
    int rows = 0;
    for (Object o : list(section("level_mapping").get("rows"))) {
      Map<String, Object> r = map(o);
      if (!"java".equals(r.get("sdk")) || !"jul".equals(r.get("logger"))) {
        continue;
      }
      Level lv = Level.parse((String) r.get("level"));
      assertEquals(num(r.get("severity")), JulHandler.severityOf(lv), String.valueOf(r));
      assertEquals(r.get("severity_text"), lv.getName());
      rows++;
    }
    assertEquals(7, rows, "the seven JUL levels");
  }

  @Test
  void jul_records_reach_the_gateway() {
    Superbased.init(online(InitOptions.builder().logs("all").logLevel("TRACE")).build());
    Logger lg = Logger.getLogger("com.acme.billing");
    Level was = lg.getLevel();
    lg.setLevel(Level.ALL);
    try {
      lg.log(Level.WARNING, "order {0} slow", "o-1");
      lg.log(Level.FINE, "fine detail");
    } finally {
      lg.setLevel(was);
    }
    assertTrue(Superbased.flush());
    List<LogRecordData> recs = new ArrayList<>(sent);
    assertEquals(2, recs.size(), String.valueOf(recs));
    LogRecordData warn = recs.get(0);
    assertEquals("com.acme.billing", warn.getInstrumentationScopeInfo().getName());
    assertEquals(13, warn.getSeverity().getSeverityNumber());
    assertEquals("WARNING", warn.getSeverityText());
    assertEquals("order o-1 slow", body(warn));
    assertEquals(getClass().getName() + ".jul_records_reach_the_gateway", attr(warn, LogShape.CODE_FUNCTION_NAME));
    assertEquals("CollectorCasesTest.java", attr(warn, LogShape.CODE_FILE_PATH));
    assertNotNull(warn.getAttributes().get(AttributeKey.longKey(LogShape.CODE_LINE_NUMBER)));
    assertEquals("FINE", recs.get(1).getSeverityText());
    Http.Call post = null;
    for (Http.Call call : calls) {
      if (call.url.endsWith("/v1/logs")) {
        post = call;
      }
    }
    assertNotNull(post);
    assertEquals(GATEWAY + "/v1/logs", post.url);
    assertEquals("Bearer ik_1.s", post.headers.get("Authorization"));
    assertEquals("application/x-protobuf", post.headers.get("Content-Type"));
    assertEquals(2L, num(Superbased.diagnostics().get("logs_exported")));
  }

  // --- volume ---------------------------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void rate_cap(int i) {
    Map<String, Object> c = caseOf("rate_cap", i);
    LogCollector g = gate(Map.of("logs", "all", "log_level", "TRACE", "log_rate", c.get("log_rate")), null, null);
    // Every record in time order: at the same time in group order, within a group in order.
    List<long[]> offers = new ArrayList<>();
    List<Object> groups = list(c.get("groups"));
    for (int gi = 0; gi < groups.size(); gi++) {
      Map<String, Object> grp = map(groups.get(gi));
      long sev = grp.containsKey("severity") ? num(grp.get("severity")) : 17;
      for (int k = 0; k < num(grp.get("count")); k++) {
        offers.add(new long[] {num(grp.get("at_ms")) + k * num(grp.get("every_ms")), gi, k, sev});
      }
    }
    offers.sort(Comparator.<long[]>comparingLong(r -> r[0]).thenComparingLong(r -> r[1]).thenComparingLong(r -> r[2]));
    int kept = 0;
    int keptError = 0;
    int capped = 0;
    for (long[] r : offers) {
      LogCollector.Outcome out = g.offer(record("app", (int) r[3], "r" + r[1] + "-" + r[2], null), r[0]);
      if (out == LogCollector.Outcome.QUEUED) {
        kept++;
        if (r[3] >= 17) {
          keptError++;
        }
      } else if (out == LogCollector.Outcome.RATE_CAP) {
        capped++;
      }
    }
    Map<String, Object> want = map(c.get("want"));
    assertEquals(num(want.get("kept")), kept, c.get("name") + " kept");
    assertEquals(num(want.get("rate_cap")), capped, c.get("name") + " rate_cap");
    if (want.containsKey("kept_error")) {
      assertEquals(num(want.get("kept_error")), keptError, c.get("name") + " kept_error");
    }
    assertEquals(capped, Collectors.STATS.rateCap.get());
  }

  @Test
  void rate_cap_reserve() {
    Map<String, Object> sec = section("rate_cap");
    assertEquals(num(sec.get("units_per_token")), LogRules.UNITS_PER_TOKEN);
    assertEquals(num(sec.get("reserve_divisor")), LogRules.RESERVE_DIVISOR);
    for (Object o : list(sec.get("reserve_cases"))) {
      Map<String, Object> row = map(o);
      assertEquals(num(row.get("reserve")), LogRules.reserveTokens((int) num(row.get("log_rate"))), "reserve at " + row.get("log_rate"));
    }
  }

  /** The contract's trace id for a span label: its UTF-8 bytes in hex, left-padded to 32 characters. */
  static String labelTraceId(String label) {
    StringBuilder hex = new StringBuilder();
    for (byte b : label.getBytes(StandardCharsets.UTF_8)) {
      hex.append(String.format("%02x", b));
    }
    return "0".repeat(Math.max(0, 32 - hex.length())) + hex;
  }

  /** The span of a volume record's span column: "trace:<label>" (sampled), "unsampled:<label>", or none. */
  static SpanContext volumeSpan(Object spec) {
    if (spec == null || "none".equals(spec)) {
      return null;
    }
    String s = (String) spec;
    int colon = s.indexOf(':');
    return SpanContext.create(
        labelTraceId(s.substring(colon + 1)),
        "0000000000000051",
        s.startsWith("trace:") ? TraceFlags.getSampled() : TraceFlags.getDefault(),
        TraceState.getDefault());
  }

  /** A volume record as the gate takes it: [t, logger, severity, template, message, span]. */
  static LogShape.In volumeIn(Object[] r) {
    LogShape.In in = record((String) r[1], (int) (long) r[2], (String) r[3], (String) r[4]);
    in.spanContext = volumeSpan(r[5]);
    return in;
  }

  /** A volume case's mode: its own, else all (with log_level TRACE). */
  static Map<String, Object> volumeArgs(Map<String, Object> c) {
    return Map.of("logs", c.getOrDefault("logs", "all"), "log_level", "TRACE", "log_rate", c.get("log_rate"));
  }

  /** A volume case's records (the dedup shape, or a generated run), with its fill inserted. */
  static List<Object[]> volumeRecords(Map<String, Object> c) {
    List<Object[]> out = new ArrayList<>();
    if (c.containsKey("generate")) {
      Map<String, Object> g = map(c.get("generate"));
      int keys = (int) num(g.get("distinct_keys"));
      long every = num(g.get("every_ms"));
      for (int k = 0; k < keys; k++) {
        out.add(new Object[] {k * every, "app", 17L, "key-" + k, null, null});
      }
      out.add(new Object[] {keys * every, "app", 17L, "key-" + num(g.get("then_repeat_key")), null, null});
      return out;
    }
    for (Object o : list(c.get("records"))) {
      List<Object> r = list(o);
      out.add(new Object[] {num(r.get(0)), r.get(1), num(r.get(2)), r.get(3), r.size() > 4 ? r.get(4) : null, r.size() > 5 ? r.get(5) : null});
    }
    if (c.containsKey("fill")) {
      Map<String, Object> f = map(c.get("fill"));
      List<Object[]> fill = new ArrayList<>();
      for (int k = 0; k < num(f.get("count")); k++) {
        fill.add(new Object[] {num(f.get("at_ms")), "app", 17L, "fill-" + k, null, null});
      }
      out.addAll((int) num(f.get("before")), fill);
    }
    return out;
  }

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void dedup(int i) {
    Map<String, Object> c = caseOf("dedup", i);
    LogCollector g = gate(volumeArgs(c), null, null);
    Map<LogCollector.Outcome, Integer> got = new java.util.EnumMap<>(LogCollector.Outcome.class);
    for (Object[] r : volumeRecords(c)) {
      LogCollector.Outcome out = g.offer(volumeIn(r), (long) r[0]);
      got.merge(out, 1, Integer::sum);
    }
    Map<String, Object> want = map(c.get("want"));
    assertEquals(num(want.get("kept")), (long) got.getOrDefault(LogCollector.Outcome.QUEUED, 0), c.get("name") + " kept");
    assertEquals(num(want.get("duplicate")), (long) got.getOrDefault(LogCollector.Outcome.DUPLICATE, 0), c.get("name") + " duplicate");
    assertEquals(num(want.get("rate_cap")), (long) got.getOrDefault(LogCollector.Outcome.RATE_CAP, 0), c.get("name") + " rate_cap");
  }

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void drop_summary(int i) {
    Map<String, Object> sec = section("drop_summary");
    Map<String, Object> c = caseOf("drop_summary", i);
    LogCollector g = gate(volumeArgs(c), null, null);
    List<Object[]> recs = volumeRecords(c);
    List<Long> ticks = new ArrayList<>();
    for (Object t : list(c.get("ticks"))) {
      ticks.add(num(t));
    }
    List<Map<String, Object>> summaries = new ArrayList<>();
    int r = 0;
    for (long tick : ticks) {
      while (r < recs.size() && (long) recs.get(r)[0] < tick) {
        Object[] rec = recs.get(r++);
        g.offer(volumeIn(rec), (long) rec[0]);
      }
      LogRecordData s = g.summaryTick();
      if (s == null) {
        continue;
      }
      assertEquals(sec.get("scope_name"), s.getInstrumentationScopeInfo().getName());
      assertEquals(num(sec.get("severity")), s.getSeverity().getSeverityNumber());
      assertEquals(sec.get("severity_text"), s.getSeverityText());
      Map<String, Object> got = new LinkedHashMap<>();
      got.put("at_ms", tick);
      long total = 0;
      for (String k : List.of("rate_cap", "duplicate", "queue_full", "paused")) {
        Long v = s.getAttributes().get(AttributeKey.longKey("sbo.logs.dropped." + k));
        got.put(k, v);
        total += v;
      }
      got.put("total", total);
      List<String> reasons = new ArrayList<>();
      for (Object o : list(sec.get("reasons"))) {
        Map<String, Object> reason = map(o);
        long n = (Long) got.get(reason.get("key"));
        if (n > 0) {
          reasons.add(((String) reason.get("text")).replace("{n}", String.valueOf(n)).replace("{log_rate}", String.valueOf(num(c.get("log_rate")))));
        }
      }
      String bodyWant =
          ((String) sec.get("body_format"))
              .replace("{total}", String.valueOf(total))
              .replace("{reasons}", String.join((String) sec.get("reasons_separator"), reasons));
      assertEquals(bodyWant, body(s));
      Set<String> keys = new TreeSet<>();
      s.getAttributes().forEach((k, v) -> keys.add(k.getKey()));
      assertEquals(new TreeSet<>((List<String>) (List<?>) sec.get("attributes")), keys, "the summary carries no content");
      summaries.add(got);
    }
    List<Map<String, Object>> want = new ArrayList<>();
    for (Object o : list(c.get("want"))) {
      Map<String, Object> w = new LinkedHashMap<>();
      for (Map.Entry<String, Object> e : map(o).entrySet()) {
        w.put(e.getKey(), num(e.getValue()));
      }
      want.add(w);
    }
    List<Map<String, Object>> gotNorm = new ArrayList<>();
    for (Map<String, Object> s : summaries) {
      Map<String, Object> w = new LinkedHashMap<>();
      for (String k : want.isEmpty() ? s.keySet() : want.get(0).keySet()) {
        w.put(k, num(s.get(k)));
      }
      gotNorm.add(w);
    }
    assertEquals(want, gotNorm, String.valueOf(c.get("name")));
  }

  @Test
  void summary_at_shutdown_and_never_self() {
    Superbased.init(online(InitOptions.builder().logs("errors").logRate(1)).build());
    Logger lg = Logger.getLogger("com.acme.app");
    for (int k = 0; k < 5; k++) {
      lg.severe("failure " + k);
    }
    Logger.getLogger("io.opentelemetry.exporter.internal.http.HttpExporter").severe("Failed to export logs");
    Map<String, Object> dropped = map(Superbased.diagnostics().get("logs_dropped"));
    assertEquals(3L, num(dropped.get("rate_cap")));
    assertEquals(1L, num(dropped.get("self")));
    Superbased.shutdown();
    LogRecordData summary = null;
    for (LogRecordData r : sent) {
      if (LogRules.SUMMARY_SCOPE.equals(r.getInstrumentationScopeInfo().getName())) {
        summary = r;
      }
    }
    assertNotNull(summary, "one more summary at shutdown");
    assertEquals(3L, summary.getAttributes().get(AttributeKey.longKey("sbo.logs.dropped.rate_cap")));
    assertEquals(0L, summary.getAttributes().get(AttributeKey.longKey("sbo.logs.dropped.duplicate")), "self is not in the summary");
  }

  @Test
  void drop_summary_reasons_match_the_contract() {
    Map<String, Object> sec = section("drop_summary");
    LogRules.Pending p = new LogRules.Pending();
    p.rateCap = 1;
    p.duplicate = 2;
    p.queueFull = 3;
    p.paused = 4;
    List<String> reasons = new ArrayList<>();
    for (Object o : list(sec.get("reasons"))) {
      Map<String, Object> reason = map(o);
      long n = Map.of("rate_cap", 1L, "duplicate", 2L, "queue_full", 3L, "paused", 4L).get(reason.get("key"));
      reasons.add(((String) reason.get("text")).replace("{n}", String.valueOf(n)).replace("{log_rate}", "100"));
    }
    String want = ((String) sec.get("body_format")).replace("{total}", "10").replace("{reasons}", String.join((String) sec.get("reasons_separator"), reasons));
    assertEquals(want, LogRules.summaryBody(p, 100));
  }

  /** Ruling L-495 7, end to end through java.util.logging: 20 sampled traces in one minute. */
  @Test
  void twenty_traces_in_one_minute_each_arrive() {
    Superbased.init(online(InitOptions.builder().logs("trace")).build());
    Logger lg = Logger.getLogger("com.acme.l495");
    io.opentelemetry.api.trace.Tracer tracer = Superbased.tracerProvider().get("l495");
    for (int k = 0; k < 20; k++) {
      io.opentelemetry.api.trace.Span span = tracer.spanBuilder("question").startSpan();
      try (io.opentelemetry.context.Scope ignored = span.makeCurrent()) {
        lg.info("question received");
        lg.log(Level.SEVERE, "lookup failed", new IllegalStateException("no row " + k));
      } finally {
        span.end();
      }
    }
    Map<String, Object> dropped = map(Superbased.diagnostics().get("logs_dropped"));
    assertEquals(0L, num(dropped.get("duplicate")));
    assertEquals(0L, num(dropped.get("rate_cap")));
    Superbased.shutdown();
    Set<String> infos = new TreeSet<>();
    Set<String> errors = new TreeSet<>();
    int summaries = 0;
    for (LogRecordData r : sent) {
      String scope = r.getInstrumentationScopeInfo().getName();
      if (LogRules.SUMMARY_SCOPE.equals(scope)) {
        summaries++;
      } else if ("com.acme.l495".equals(scope)) {
        assertTrue(r.getSpanContext().isValid(), "in its trace");
        (r.getSeverity().getSeverityNumber() >= 17 ? errors : infos).add(r.getSpanContext().getTraceId());
      }
    }
    assertEquals(20, infos.size(), "the same INFO line once per trace");
    assertEquals(20, errors.size(), "the same exception once per trace");
    assertEquals(0, summaries, "nothing dropped, no summary");
  }

  @Test
  void an_uncaught_exception_is_kept_once_per_trace() {
    LogCollector g = gate(Map.of("logs", "errors"), null, null);
    IllegalStateException e = new IllegalStateException("boom");
    int queued = 0;
    for (String spec : List.of("trace:a", "trace:b", "trace:a", "none", "none")) {
      SpanContext sc = volumeSpan(spec);
      io.opentelemetry.api.trace.Span span = sc == null ? io.opentelemetry.api.trace.Span.getInvalid() : io.opentelemetry.api.trace.Span.wrap(sc);
      try (io.opentelemetry.context.Scope ignored = span.makeCurrent()) {
        if (g.offerUncaught(e) == LogCollector.Outcome.QUEUED) {
          queued++;
        }
      }
    }
    assertEquals(3, queued);
    assertEquals(2L, Collectors.STATS.duplicate.get());
  }

  @Test
  void a_full_queue_drops_and_counts() {
    LogCollector g = gate(Map.of("logs", "errors", "log_rate", 10000L), null, null);
    int full = 0;
    for (int k = 0; k < LogCollector.MAX_QUEUE + 5; k++) {
      if (g.offer(record("app", 17, "q" + k, null), k * 10L) == LogCollector.Outcome.QUEUE_FULL) {
        full++;
      }
    }
    assertEquals(5, full);
    assertEquals(5L, Collectors.STATS.queueFull.get());
    assertEquals(5L, num(g.summaryTick().getAttributes().get(AttributeKey.longKey("sbo.logs.dropped.queue_full"))));
  }

  // --- self-loop guard ------------------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void self_loop_guard(int i) {
    Map<String, Object> c = caseOf("self_loop_guard", i);
    Map<String, Object> rules = map(map(section("self_loop_guard").get("rules")).get("java"));
    assertEquals(rules.get("drop_logger_prefixes"), LogRules.SELF_LOGGER_PREFIXES);
    LogCollector g = gate(Map.of("logs", "all", "log_level", "TRACE"), null, null);
    LogShape.In in = record((String) c.get("logger"), 17, (String) c.get("message"), null);
    LogCollector.Outcome[] out = new LogCollector.Outcome[1];
    if (Boolean.TRUE.equals(c.get("in_export"))) {
      Export.markedExport(() -> out[0] = g.offer(in, 0));
    } else {
      out[0] = g.offer(in, 0);
    }
    if ("self".equals(c.get("want"))) {
      assertEquals(LogCollector.Outcome.SELF, out[0], String.valueOf(c));
      assertEquals(1L, Collectors.STATS.self.get());
      assertNull(g.summaryTick(), "self never reaches the drop summary");
    } else {
      assertEquals(LogCollector.Outcome.QUEUED, out[0], String.valueOf(c));
      assertEquals(0L, Collectors.STATS.self.get());
    }
  }

  @Test
  void the_export_threads_are_self() throws Exception {
    LogCollector g = gate(Map.of("logs", "all", "log_level", "TRACE"), null, null);
    LogCollector.Outcome[] out = new LogCollector.Outcome[1];
    Thread t = new Thread(() -> out[0] = g.offer(record("com.acme.billing", 17, "x", null), 0), Export.EXPORT_THREAD_PREFIX + "test");
    t.start();
    t.join();
    assertEquals(LogCollector.Outcome.SELF, out[0]);
  }

  // --- the record -----------------------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void log_record(int i) {
    Map<String, Object> sec = section("log_record");
    Map<String, Object> c = caseOf("log_record", i);
    Map<String, Object> rc = map(c.get("record"));
    Map<String, Object> args = new LinkedHashMap<>();
    args.put("logs", "all");
    args.put("log_level", "TRACE");
    args.put("log_attributes", c.get("log_attributes"));
    LogCollector g = gate(args, null, null);
    LogShape.In in = record((String) rc.get("logger"), (int) num(rc.get("severity")), (String) rc.get("template"), (String) rc.get("message"));
    in.extras = map(rc.get("extras"));
    in.spanContext = spanOf(rc.get("span"));
    assertEquals(LogCollector.Outcome.QUEUED, g.offer(in, 0));
    LogRecordData r = g.queued().get(0);
    Map<String, Object> want = map(c.get("want"));
    assertEquals(want.get("scope_name"), r.getInstrumentationScopeInfo().getName());
    assertEquals(want.get("body"), body(r));
    assertEquals(want.get("has_trace_id"), r.getSpanContext().isValid());
    if (Boolean.TRUE.equals(want.get("has_trace_id"))) {
      assertEquals(SAMPLED.getTraceId(), r.getSpanContext().getTraceId());
      assertEquals(SAMPLED.getSpanId(), r.getSpanContext().getSpanId());
    }
    if ("allowed_attributes".equals(want.get("attribute_keys_subset_of"))) {
      List<Object> allowed = list(sec.get("allowed_attributes"));
      r.getAttributes().forEach((k, v) -> assertTrue(allowed.contains(k.getKey()), k.getKey()));
      assertEquals(Set.copyOf(allowed), Set.copyOf(LogShape.ALLOWED));
    }
    for (Object k : list(want.get("absent_attributes"))) {
      assertNull(attr(r, (String) k), (String) k);
    }
    for (Map.Entry<String, Object> e : map(want.get("present_attributes")).entrySet()) {
      assertEquals(e.getValue(), attr(r, e.getKey()));
    }
    assertNull(r.getEventName(), "no event_name");
  }

  @Test
  void the_resource_has_an_instance_and_no_command_line() {
    Env.set("OTEL_RESOURCE_ATTRIBUTES", "process.command_line=java -Dpassword=x,deployment.environment=prod");
    Superbased.init(online(InitOptions.builder().logs("errors").serviceName("checkout")).build());
    Logger.getLogger("com.acme").severe("boom");
    assertTrue(Superbased.flush());
    Resource res = sent.get(0).getResource();
    assertEquals(Collectors.INSTANCE_ID, res.getAttribute(AttributeKey.stringKey("service.instance.id")));
    assertEquals("checkout", res.getAttribute(AttributeKey.stringKey("service.name")));
    for (String k : list(section("runtime_metrics").get("forbidden_resource_attributes")).toArray(new String[0])) {
      assertNull(res.getAttribute(AttributeKey.stringKey(k)), k);
    }
  }

  // --- exceptions -----------------------------------------------------------------------------

  /** The server's JVM frame rule (internal/orgserver/obslog reJVM): the first frame line. */
  static final Pattern JVM_FRAME =
      Pattern.compile("^\\s*at ([\\w$.<>/]+)\\(([\\w$-]+\\.(?:java|kt|scala|groovy|clj)|Native Method|Unknown Source)(?::(\\d+))?\\)\\s*$");

  static String topFrame(String stack) {
    for (String line : stack.replace("\r\n", "\n").split("\n")) {
      Matcher m = JVM_FRAME.matcher(line);
      if (m.matches()) {
        return m.group(1) + " (" + m.group(2) + (m.group(3) == null ? "" : ":" + m.group(3)) + ")";
      }
    }
    return null;
  }

  static void charge() {
    throw new IllegalStateException("card declined", new IOException("reset"));
  }

  @Test
  void exceptions() {
    int samples = 0;
    for (Object o : list(section("exceptions").get("samples"))) {
      Map<String, Object> s = map(o);
      if (!"java".equals(s.get("sdk"))) {
        continue;
      }
      samples++;
      Map<String, Object> a = map(s.get("attributes"));
      Map<String, Object> want = map(s.get("want"));
      assertEquals(want.get("top_frame"), topFrame((String) a.get("exception.stacktrace")));
      IllegalStateException e = assertThrows(IllegalStateException.class, CollectorCasesTest::charge);
      LogShape.In in = record("app", 17, "x", "x");
      in.thrown = e;
      LogRecordData r = LogShape.shape(in, new LogShape.Rules(true, null, 4096, false), Resource.getDefault());
      assertEquals(e.getClass().getName(), attr(r, "exception.type"));
      assertEquals("card declined", attr(r, "exception.message"));
      String stack = attr(r, "exception.stacktrace");
      assertTrue(stack.contains("Caused by: java.io.IOException: reset"), stack);
      String top = topFrame(stack);
      assertNotNull(top, "the server's rule parses the SDK's own rendering");
      assertTrue(top.startsWith(CollectorCasesTest.class.getName() + ".charge (CollectorCasesTest.java:"), top);
      // capture_content off: the sample's content_off stack, from the same
      // throwable (its frames set to the sample's) and from the text alone.
      Map<String, Object> off = map(s.get("content_off"));
      assertFalse(off.containsKey("exception.message"));
      IllegalStateException same = new IllegalStateException("card declined", new IOException("reset"));
      same.setStackTrace(new StackTraceElement[] {
        new StackTraceElement("com.acme.billing.Charger", "charge", "Charger.java", 17),
        new StackTraceElement("com.acme.web.Handler", "handle", "Handler.java", 42),
        new StackTraceElement(null, "java.base", null, "java.lang.Thread", "run", "Thread.java", 1583),
      });
      same.getCause().setStackTrace(new StackTraceElement[] {
        new StackTraceElement("com.acme.net.Client", "send", "Client.java", 88),
        same.getStackTrace()[1],
        same.getStackTrace()[2],
      });
      assertEquals(a.get("exception.stacktrace"), LogShape.stackOf(same).replace(System.lineSeparator(), "\n"), "the sample is printStackTrace's");
      String offStack = (String) off.get("exception.stacktrace");
      assertEquals(offStack, LogShape.bareStackOf(same).replace(System.lineSeparator(), "\n"));
      String head = offStack.substring(0, offStack.indexOf("Caused by: "));
      assertEquals(head, LogShape.stackWithoutMessages((String) a.get("exception.stacktrace"), (String) a.get("exception.type"), (String) a.get("exception.message")));
      assertEquals(want.get("top_frame"), topFrame(offStack));
      assertEquals(want.get("top_frame"), topFrame(head));
      in.thrown = e;
      String offOwn = attr(LogShape.shape(in, new LogShape.Rules(false, null, 4096, false), Resource.getDefault()), "exception.stacktrace");
      assertFalse(offOwn.contains("card declined") || offOwn.contains("reset"), offOwn);
      assertEquals(top, topFrame(offOwn));
    }
    assertEquals(1, samples);
  }

  @Test
  void stacktrace_cap() {
    Map<String, Object> sec = section("stacktrace_cap");
    assertTrue(list(sec.get("innermost_first")).contains("java"));
    assertEquals(num(sec.get("max_lines")), LogShape.MAX_STACK_LINES);
    assertEquals(num(sec.get("max_chars")), LogShape.MAX_STACK_CHARS);
    assertEquals(sec.get("marker_tail"), LogShape.STACK_MARKER_TAIL);
    String small = "java.lang.IllegalStateException: x\n\tat a.B.c(B.java:1)\n";
    assertEquals(small, LogShape.capStack(small), "within both bounds: unchanged");
    StringBuilder sb = new StringBuilder("java.lang.IllegalStateException: deep");
    for (int k = 0; k < 400; k++) {
      sb.append("\n\tat a.B.f").append(k).append("(B.java:").append(k + 1).append(')');
    }
    String cut = LogShape.capStack(sb.toString());
    assertTrue(cut.endsWith((String) sec.get("marker_tail")));
    String kept = cut.substring(0, cut.length() - ((String) sec.get("marker_tail")).length());
    assertEquals(300, kept.split("\n", -1).length);
    assertEquals("a.B.f0 (B.java:1)", topFrame(cut), "the innermost frame is kept");
    String wide = "java.lang.Error: " + "é".repeat(20000);
    String c2 = LogShape.capStack(wide);
    assertEquals(16384 + 1 + "…[truncated]".length(), c2.codePointCount(0, c2.length()));
    String exactLines = "x\n".repeat(299) + "x";
    assertEquals(exactLines, LogShape.capStack(exactLines), "300 lines is within the bound");
    assertTrue(LogShape.capStack(exactLines + "\n").endsWith("…[truncated]"), "a trailing newline's empty piece counts");
  }

  // --- uncaught -------------------------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void uncaught(int i) throws Exception {
    Map<String, Object> c = caseOf("uncaught", i);
    Map<String, Object> want = map(c.get("want"));
    Map<String, Object> hook = map(list(map(section("uncaught").get("hooks")).get("java")).get(0));
    AtomicInteger previousCalls = new AtomicInteger();
    Thread.UncaughtExceptionHandler prev = (t, e) -> previousCalls.incrementAndGet();
    Thread.setDefaultUncaughtExceptionHandler(Boolean.TRUE.equals(c.get("previous_hook")) ? prev : null);
    Map<String, Object> args = new LinkedHashMap<>();
    args.put("logs", c.get("mode"));
    if (c.containsKey("log_level")) {
      args.put("log_level", c.get("log_level"));
    }
    if (c.containsKey("log_rate")) {
      args.put("log_rate", c.get("log_rate"));
    }
    int inits = c.containsKey("init_calls") ? (int) num(c.get("init_calls")) : 1;
    for (int k = 0; k < inits; k++) {
      Superbased.init(online(options(args)).build());
    }
    if ("off".equals(c.get("mode"))) {
      assertFalse(UncaughtHook.installed());
    } else {
      assertTrue(UncaughtHook.installed());
    }
    if (c.containsKey("hook_installed")) {
      assertEquals(want.get("hook_installed"), UncaughtHook.installed());
    }
    for (int k = 0; k < (c.containsKey("prior_records_at_0") ? num(c.get("prior_records_at_0")) : 0); k++) {
      Logger.getLogger("com.acme.app").severe("prior " + k);
    }
    PrintStream err = System.err;
    ByteArrayOutputStream captured = new ByteArrayOutputStream();
    System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
    try {
      Thread t =
          new Thread(
              () -> {
                throw new IllegalStateException("card declined");
              },
              "worker-1");
      t.start();
      t.join(10_000);
    } finally {
      System.setErr(err);
    }
    List<LogRecordData> recs = new ArrayList<>();
    for (LogRecordData r : sent) {
      if (LogRules.UNCAUGHT_SCOPE.equals(r.getInstrumentationScopeInfo().getName())) {
        recs.add(r);
      }
    }
    assertEquals(num(want.get("records")), recs.size(), c.get("name") + ": " + sent);
    if (!recs.isEmpty()) {
      LogRecordData r = recs.get(0);
      assertEquals(num(hook.get("severity")), r.getSeverity().getSeverityNumber());
      assertEquals(hook.get("severity_text"), r.getSeverityText());
      assertEquals("java.lang.IllegalStateException: card declined", body(r));
      assertEquals("java.lang.IllegalStateException", attr(r, "exception.type"));
      assertNotNull(attr(r, "exception.stacktrace"));
    }
    if (want.containsKey("previous_calls")) {
      assertEquals(num(want.get("previous_calls")), previousCalls.get());
    }
    if (Boolean.TRUE.equals(want.get("default_runs"))) {
      String out = captured.toString(StandardCharsets.UTF_8);
      assertTrue(out.contains("Exception in thread \"worker-1\" java.lang.IllegalStateException: card declined"), out);
    }
    if (want.containsKey("rate_cap")) {
      assertEquals(num(want.get("rate_cap")), Collectors.STATS.rateCap.get());
    }
  }

  @Test
  void shutdown_restores_only_our_own_hook() {
    Thread.UncaughtExceptionHandler prev = (t, e) -> {};
    Thread.setDefaultUncaughtExceptionHandler(prev);
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    assertTrue(UncaughtHook.installed());
    Superbased.shutdown();
    assertEquals(prev, Thread.getDefaultUncaughtExceptionHandler());
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    Thread.UncaughtExceptionHandler app = (t, e) -> {};
    Thread.setDefaultUncaughtExceptionHandler(app);
    Superbased.shutdown();
    assertEquals(app, Thread.getDefaultUncaughtExceptionHandler(), "the app's later handler stays");
  }

  // --- content --------------------------------------------------------------------------------

  static BiFunction<Object, String, Object> maskOf(String spec) {
    if (spec == null) {
      return null;
    }
    String[] p = spec.split(":", 2);
    return (v, key) -> {
      if (!key.equals(p[1])) {
        return v;
      }
      switch (p[0]) {
        case "drop":
          return null;
        case "upper":
          return String.valueOf(v).toUpperCase(Locale.ROOT);
        case "raise":
          throw new IllegalStateException("mask failed");
        default:
          throw new IllegalArgumentException(spec);
      }
    };
  }

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void content(int i) {
    Map<String, Object> sec = section("content");
    assertEquals(sec.get("mark"), Pipeline.TRUNCATED_MARK);
    Map<String, Object> limits = map(sec.get("extras_limits"));
    assertEquals(num(limits.get("max_keys")), LogShape.MAX_EXTRAS);
    assertEquals(num(limits.get("max_key_chars")), LogShape.MAX_EXTRA_KEY_CHARS);
    assertEquals(num(limits.get("max_value_chars")), LogShape.MAX_EXTRA_VALUE_CHARS);
    Map<String, Object> c = caseOf("content", i);
    int bodyMax = c.containsKey("log_body_max_chars") ? (int) num(c.get("log_body_max_chars")) : 4096;
    boolean capture = !Boolean.FALSE.equals(c.get("capture_content"));
    LogShape.Rules rules =
        new LogShape.Rules(capture, maskOf((String) c.get("mask")), bodyMax, Boolean.TRUE.equals(c.get("log_attributes")));
    // Each case runs twice: as a JUL record or an uncaught exception hands it
    // over (the throwable), and as Logback's or Log4j2's record does (only the
    // rendered text: type, message and printStackTrace's stack).
    for (boolean textOnly : new boolean[] {false, true}) {
      String mode = c.get("name") + (textOnly ? " (text)" : " (throwable)");
      Pipeline.COUNTERS.reset();
      LogShape.In in = record("app", 17, "t", c.containsKey("body") ? text(c.get("body")) : "a log line");
      Throwable thrown = null;
      if (c.containsKey("exception")) {
        Map<String, Object> e = map(c.get("exception"));
        String message = ((String) e.get("message")).replace("{frame_line}", String.valueOf(map(c.get("frame_lines")).get("java")));
        Map<String, Object> cause = map(e.get("cause"));
        thrown = raised(message, cause.isEmpty() ? null : raised((String) cause.get("message"), null));
        in.exceptionType = (String) e.get("type");
        if (textOnly) {
          in.exceptionMessage = thrown.getMessage();
          in.exceptionStack = LogShape.stackOf(thrown);
        } else {
          in.thrown = thrown;
        }
      }
      in.extras = contentExtras(map(c.get("extras")));
      LogRecordData r = LogShape.shape(in, rules, Resource.getDefault());
      Map<String, Object> want = map(c.get("want"));
      for (Map.Entry<String, Object> e : want.entrySet()) {
        Object w = e.getValue();
        String st = attr(r, "exception.stacktrace");
        switch (e.getKey()) {
          case "body":
            assertEquals(w == null ? null : text(w), body(r), mode);
            break;
          case "exception.message":
          case "exception.type":
            assertEquals(w, attr(r, e.getKey()), mode + ": " + e.getKey());
            break;
          case "stacktrace_kept":
            assertEquals(w, st != null, mode);
            break;
          case "mask_errors":
            assertEquals(num(w), Pipeline.COUNTERS.maskErrors, mode);
            break;
          case "extra_keys":
            {
              List<String> keys = new ArrayList<>();
              r.getAttributes().forEach((k, v) -> keys.add(k.getKey()));
              Collections.sort(keys);
              Map<String, Object> ek = map(w);
              assertEquals(num(ek.get("count")), keys.size(), mode);
              assertEquals(ek.get("first"), keys.get(0), mode);
              assertEquals(ek.get("last"), keys.get(keys.size() - 1), mode);
              break;
            }
          case "present_attributes":
            for (Map.Entry<String, Object> p : map(w).entrySet()) {
              assertEquals(text(p.getValue()), attr(r, p.getKey()), mode + ": " + p.getKey());
            }
            break;
          case "dropped_key_chars":
            r.getAttributes().forEach((k, v) -> assertTrue(k.getKey().length() < num(w), mode + ": " + k.getKey()));
            break;
          case "no_extras":
            r.getAttributes().forEach((k, v) -> assertTrue(LogShape.ALLOWED.contains(k.getKey()), mode + ": extra " + k.getKey()));
            break;
          case "stack_has_frame":
            assertNotNull(topFrame(st), mode + ": " + st);
            break;
          case "stack_unchanged":
            assertEquals(LogShape.stackOf(thrown), st, mode + ": printStackTrace's own rendering");
            break;
          case "absent_text":
            {
              String t = (String) w;
              assertFalse(String.valueOf(body(r)).contains(t), mode + ": body");
              r.getAttributes().forEach((k, v) -> assertFalse(k.getKey().contains(t) || String.valueOf(v).contains(t), mode + ": " + k.getKey() + " = " + v));
              break;
            }
          default:
            throw new IllegalStateException("unknown want key " + e.getKey());
        }
      }
    }
  }

  /** A RuntimeException really thrown (so it has frames), with its cause. */
  static RuntimeException raised(String message, Throwable cause) {
    try {
      throw new RuntimeException(message, cause);
    } catch (RuntimeException e) {
      return e;
    }
  }

  static Map<String, Object> contentExtras(Map<String, Object> spec) {
    Map<String, Object> extras = new LinkedHashMap<>();
    for (Map.Entry<String, Object> e : spec.entrySet()) {
      Object v = e.getValue();
      if (e.getKey().equals("generate")) {
        Map<String, Object> g = map(v);
        for (int k = 0; k < num(g.get("count")); k++) {
          extras.put(g.get("key_prefix") + String.format(Locale.ROOT, "%0" + num(g.get("pad")) + "d", k), "v" + k);
        }
      } else if (v instanceof Map && map(v).containsKey("key_repeat")) {
        Map<String, Object> m = map(v);
        extras.put(((String) m.get("key_repeat")).repeat((int) num(m.get("key_times"))), m.get("value"));
      } else {
        extras.put(e.getKey(), v instanceof Map ? repeat(map(v)) : v);
      }
    }
    return extras;
  }

  @Test
  void content_off_stack_from_the_throwable() {
    String s = "SENTINEL-4242";
    RuntimeException main = raised("card " + s, raised("reset " + s, null));
    main.addSuppressed(raised("closing " + s, null));
    String on = LogShape.stackOf(main);
    String off = LogShape.bareStackOf(main);
    assertTrue(on.contains(s), on);
    assertFalse(off.contains(s), off);
    // printStackTrace's lines, each exception line reduced to its type
    String nl = System.lineSeparator();
    List<String> want = new ArrayList<>();
    for (String line : on.split(nl, -1)) {
      want.add(line.replaceFirst("^((?:\\t)*(?:Caused by: |Suppressed: )?java\\.lang\\.RuntimeException): .*$", "$1"));
    }
    assertEquals(String.join(nl, want), off);
    assertEquals(topFrame(on), topFrame(off));
    // a cycle prints its circular reference by type
    RuntimeException a = new RuntimeException("a " + s);
    RuntimeException b = new RuntimeException("b " + s, a);
    a.initCause(b);
    String cyc = LogShape.bareStackOf(a);
    assertFalse(cyc.contains(s), cyc);
    assertTrue(cyc.contains("Caused by: [CIRCULAR REFERENCE: java.lang.RuntimeException]"), cyc);
    // never raised: the type alone
    IllegalStateException never = new IllegalStateException(s);
    never.setStackTrace(new StackTraceElement[0]);
    assertEquals("java.lang.IllegalStateException" + nl, LogShape.bareStackOf(never));
  }

  @Test
  void content_off_stack_from_the_text() {
    String s = "SENTINEL-4242";
    String at = "\tat com.acme.Billing.charge(Billing.java:17)\n\tat com.acme.Web.handle(Web.java:42)\n";
    String want = "java.lang.IllegalStateException\n" + at;
    String[][] rows = {
      {"one line", "java.lang.IllegalStateException: card " + s + "\n" + at + "Caused by: java.io.IOException: reset " + s + "\n\tat com.acme.Net.send(Net.java:8)\n\t... 2 more\n", "card " + s, want},
      {"multi-line", "java.lang.IllegalStateException: card\n" + s + "\n  third\n" + at, "card\n" + s + "\n  third", want},
      {"imitated frame", "java.lang.IllegalStateException: card\n\tat com.acme.Fake.fake(" + s + ".java:1)\nend\n" + at, "card\n\tat com.acme.Fake.fake(" + s + ".java:1)\nend", want},
      {"CRLF", "java.lang.IllegalStateException: card " + s + "\r\n" + at.replace("\n", "\r\n"), "card " + s, want},
      {"no message", "java.lang.IllegalStateException\n" + at, null, want},
      {"suppressed ends the frames", "java.lang.IllegalStateException: card " + s + "\n" + at + "\tSuppressed: java.io.IOException: x " + s + "\n\t\tat com.acme.Net.close(Net.java:9)\n", "card " + s, want},
      {"the message changed: the type alone", "java.lang.IllegalStateException: card " + s + "\n" + at, "other", "java.lang.IllegalStateException\n"},
    };
    for (String[] row : rows) {
      String got = LogShape.stackWithoutMessages(row[1], "java.lang.IllegalStateException", row[2]);
      assertEquals(row[3], got, row[0]);
      assertFalse(got.contains(s), row[0]);
    }
  }

  // --- destination ----------------------------------------------------------------------------

  /** Init for a destination case, with the stand-in add-on; returns it. */
  FakeAddon initDestination(Map<String, Object> c) {
    FakeAddon addon = new FakeAddon();
    Collectors.addonLoader = () -> addon;
    Object who = c.get("whoami");
    whoamiError = "error".equals(who);
    answer =
        call -> {
          if (call.url.endsWith(Collectors.WHOAMI_PATH)) {
            return who instanceof Map ? raw(200, Map.of(), who) : raw(404, Map.of(), Map.of("error", "not_found"));
          }
          return raw(200, Map.of(), Map.of());
        };
    InitOptions.Builder b = options(Map.of("logs", c.get("logs"), "metrics", c.get("metrics")));
    b.destination((String) c.get("destination")).exporter(InMemorySpanExporter.create()).orgUrl((String) c.get("gateway"));
    if (Boolean.TRUE.equals(c.get("credential"))) {
      b.apiKey("ik_1.s");
    }
    Superbased.init(b.build());
    Collectors.awaitWhoami(Duration.ofSeconds(5));
    return addon;
  }

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void destination(int i) {
    Map<String, Object> c = caseOf("destination", i);
    Map<String, Object> want = map(c.get("want"));
    initDestination(c);
    Map<String, Object> states = map(Superbased.diagnostics().get("collectors"));
    assertEquals(want.get("logs_state"), states.get("logs"), c.get("name") + " logs");
    assertEquals(want.get("logs_state"), states.get("exceptions"), c.get("name") + " exceptions");
    assertEquals(want.get("metrics_state"), states.get("metrics"), c.get("name") + " metrics");
    if (want.containsKey("notes")) {
      assertEquals(num(want.get("notes")), Collectors.notes().size(), String.valueOf(Collectors.notes()));
    }
    if (want.containsKey("warnings")) {
      assertEquals(num(want.get("warnings")), Collectors.warnings().size(), String.valueOf(Collectors.warnings()));
    }
    if (want.containsKey("logs_url")) {
      Logger.getLogger("com.acme").severe("boom");
    }
    Superbased.flush();
    List<String> posts = new ArrayList<>();
    for (Http.Call call : calls) {
      if ("POST".equals(call.method)) {
        posts.add(call.url);
        assertTrue(call.url.startsWith((String) c.get("gateway")), "never the machine: " + call.url);
        assertEquals("Bearer ik_1.s", call.headers.get("Authorization"));
      }
    }
    if (want.containsKey("logs_url")) {
      assertTrue(posts.contains(want.get("logs_url")), String.valueOf(posts));
    }
    if (want.containsKey("metrics_url")) {
      assertTrue(posts.contains(want.get("metrics_url")), String.valueOf(posts));
    }
    if (want.containsKey("local_log_exports")) {
      assertEquals(num(want.get("local_log_exports")), posts.stream().filter(u -> !u.startsWith(GATEWAY)).count());
    }
    if (!"on".equals(want.get("logs_state"))) {
      assertFalse(posts.stream().anyMatch(u -> u.endsWith("/v1/logs")), String.valueOf(posts));
    }
  }

  // --- export refusals ------------------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void export_refusals(int i) {
    Map<String, Object> sec = section("export_refusals");
    assertEquals(sec.get("logs_quota_code"), LogCollector.LOGS_QUOTA_CODE);
    Map<String, Object> c = caseOf("export_refusals", i);
    Map<String, Object> want = map(c.get("want"));
    Map<String, String> headers = envOf(c.get("headers"));
    Http.Raw refusal = raw((int) num(c.get("status")), headers, c.get("body"));
    if ("metrics".equals(c.get("signal"))) {
      FakeAddon addon = new FakeAddon();
      Collectors.addonLoader = () -> addon;
      answer = call -> call.url.endsWith("/v1/metrics") ? refusal : raw(200, Map.of(), Map.of());
      InMemorySpanExporter spans = InMemorySpanExporter.create();
      Superbased.init(online(InitOptions.builder().metrics("runtime")).exporter(spans).build());
      Superbased.flush();
      Superbased.flush();
      assertEquals(want.get("state"), map(Superbased.diagnostics().get("collectors")).get("metrics"));
      assertEquals(num(want.get("warnings")), Collectors.warnings().size(), String.valueOf(Collectors.warnings()));
      assertTracesFlow(spans);
      return;
    }
    if (want.containsKey("traces_affected")) {
      // End to end: the refusal from the gateway, and spans still export.
      answer = call -> call.url.endsWith("/v1/logs") ? refusal : raw(200, Map.of(), Map.of());
      InMemorySpanExporter spans = InMemorySpanExporter.create();
      Superbased.init(online(InitOptions.builder().logs("errors")).exporter(spans).build());
      Logger.getLogger("com.acme").severe("boom");
      Superbased.flush();
      assertEquals(want.get("state"), map(Superbased.diagnostics().get("collectors")).get("logs"));
      assertEquals(num(want.get("warnings")), Collectors.warnings().size(), String.valueOf(Collectors.warnings()));
      assertTracesFlow(spans);
      Superbased.resetForTests();
      LogCollector.retryBackoffMs = 0;
    }
    AtomicLong clock = new AtomicLong();
    long now = c.containsKey("now") ? Instant.parse((String) c.get("now")).toEpochMilli() : System.currentTimeMillis();
    CollectorSettings cs = CollectorSettings.resolve(Map.of(), InitOptions.builder().logs("errors").build());
    LogCollector g =
        new LogCollector(cs, new LogShape.Rules(true, null, 4096, false), Resource.getDefault(), body -> refusal, clock::get, () -> now);
    assertEquals(LogCollector.Outcome.QUEUED, g.offer(record("com.acme", 17, "first", null), 0));
    g.exportQueued();
    // With advance_ms the wanted state is the one after the pause has run.
    String during = c.containsKey("advance_ms") ? LogCollector.PAUSED : (String) want.get("state");
    assertEquals(during, g.state(), String.valueOf(c.get("name")));
    if (want.containsKey("paused_for_ms")) {
      assertEquals(num(want.get("paused_for_ms")), g.pausedUntilEpochMs() - now);
    }
    if (want.containsKey("warnings")) {
      assertEquals(num(want.get("warnings")), Collectors.warnings().size(), String.valueOf(Collectors.warnings()));
    }
    if (c.containsKey("then_records_within_pause")) {
      for (int k = 0; k < num(c.get("then_records_within_pause")); k++) {
        clock.addAndGet(1000);
        assertEquals(LogCollector.Outcome.PAUSED, g.offer(record("com.acme", 17, "during " + k, null), clock.get()));
      }
      assertEquals(num(want.get("paused")), Collectors.STATS.paused.get());
      assertEquals(1, Collectors.warnings().size(), "one warning per pause");
    }
    if (c.containsKey("advance_ms")) {
      clock.addAndGet(num(c.get("advance_ms")));
      assertEquals(want.get("state"), g.state());
      assertEquals(LogCollector.Outcome.QUEUED, g.offer(record("com.acme", 17, "after", null), clock.get()));
    }
  }

  /** A span still exports while logs or metrics are refused. */
  static void assertTracesFlow(InMemorySpanExporter spans) {
    try (SbSpan s = Superbased.span("after-refusal").start()) {
      assertNotNull(s);
    }
    Superbased.flush();
    assertEquals(1, spans.getFinishedSpanItems().size(), "traces are not affected");
  }

  @Test
  void a_plan_refusal_is_noted_as_for_traces() {
    Http.Raw refusal =
        raw(
            403,
            Map.of(),
            Map.of(
                "error",
                "plan_required",
                "message",
                "AI Apps ingest needs a paid plan",
                "capability",
                "org.planea.gateway",
                "upgrade_url",
                "https://superbased.app/billing"));
    CollectorSettings cs = CollectorSettings.resolve(Map.of(), InitOptions.builder().logs("errors").build());
    LogCollector g = new LogCollector(cs, new LogShape.Rules(true, null, 4096, false), Resource.getDefault(), body -> refusal, null, null);
    g.offer(record("com.acme", 17, "x", null));
    g.exportQueued();
    assertEquals("on", g.state(), "a plan refusal is not a signal refusal");
    assertNotNull(Superbased.diagnostics().get("plan_refusal"));
    assertEquals(1L, Collectors.STATS.logsFailedExports.get());
  }

  // --- serverless and the add-on --------------------------------------------------------------

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void serverless(int i) {
    Map<String, Object> c = caseOf("serverless", i);
    FakeAddon addon = new FakeAddon();
    Collectors.addonLoader = () -> addon;
    for (Map.Entry<String, String> e : envOf(c.get("env")).entrySet()) {
      Env.set(e.getKey(), e.getValue());
    }
    Superbased.init(online(options(map(c.get("args")))).build());
    Map<String, Object> want = map(c.get("want"));
    Map<String, Object> states = map(Superbased.diagnostics().get("collectors"));
    if (want.containsKey("metrics_state")) {
      assertEquals(want.get("metrics_state"), states.get("metrics"));
      assertEquals("on".equals(want.get("metrics_state")) ? 1 : 0, addon.metricStarts.get());
    }
    if (want.containsKey("logs_state")) {
      assertEquals(want.get("logs_state"), states.get("logs"));
    }
    if (want.containsKey("notes")) {
      assertEquals(num(want.get("notes")), Collectors.notes().size(), String.valueOf(Collectors.notes()));
    }
    assertEquals(
        list(section("serverless").get("env_markers")), CollectorSettings.SERVERLESS_MARKERS, "the serverless markers");
  }

  @ParameterizedTest
  @ArgumentsSource(CollectorCaseIndexes.class)
  void addon(int i) {
    Map<String, Object> row = map(map(section("addon").get("rows")).get("java"));
    assertEquals(row.get("install"), ApmSeam.INSTALL);
    Map<String, Object> c = caseOf("addon", i);
    assertFalse(Boolean.TRUE.equals(c.get("addon_installed")), "the core's test path never has the add-on");
    Collectors.addonLoader = () -> null;
    InitOptions o = online(options(map(c.get("args")))).build();
    Superbased.init(o);
    Map<String, Object> want = map(c.get("want"));
    Map<String, Object> states = map(Superbased.diagnostics().get("collectors"));
    for (String k : List.of("logs", "metrics")) {
      if (want.containsKey(k + "_state")) {
        assertEquals(want.get(k + "_state"), states.get(k), k);
      }
    }
    if (want.containsKey("notes_containing_install")) {
      long n = Collectors.notes().stream().filter(s -> s.contains(ApmSeam.INSTALL)).count();
      assertEquals(num(want.get("notes_containing_install")), n, String.valueOf(Collectors.notes()));
    }
  }

  @Test
  void the_core_loads_the_addon_by_name_only() {
    Collectors.resetForTests(); // the real loader
    assertNull(Collectors.addonLoader.get(), "no add-on on the core's class path");
    assertEquals("app.superbased.sdk.apm.Apm", ApmSeam.ADDON_CLASS);
  }

  // --- diagnostics ----------------------------------------------------------------------------

  @Test
  void diagnostics() {
    Map<String, Object> sec = section("diagnostics");
    Map<String, Object> before = Superbased.diagnostics();
    for (Object k : list(sec.get("keys"))) {
      assertTrue(before.containsKey((String) k), "diagnostics has " + k + " before init");
    }
    Superbased.init(online(InitOptions.builder().logs("errors").logRate(1)).build());
    Logger lg = Logger.getLogger("com.acme.secret");
    for (int k = 0; k < 4; k++) {
      lg.severe("card 4242 declined for alice@example.com " + k);
    }
    Map<String, Object> d = Superbased.diagnostics();
    for (Object k : list(sec.get("keys"))) {
      assertTrue(d.containsKey((String) k), "diagnostics has " + k);
    }
    Map<String, Object> dropped = map(d.get("logs_dropped"));
    assertEquals(new TreeSet<>((List<String>) (List<?>) sec.get("logs_dropped_keys")), new TreeSet<>(dropped.keySet()));
    assertEquals(2L, num(dropped.get("rate_cap")));
    Map<String, Object> states = map(d.get("collectors"));
    assertEquals(Set.of("logs", "exceptions", "metrics"), states.keySet());
    for (Object s : states.values()) {
      assertTrue(list(sec.get("states")).contains(s), String.valueOf(s));
    }
    assertEquals("errors", d.get("logs"));
    assertEquals("argument", d.get("logs_source"));
    assertEquals(17L, num(d.get("log_floor")));
    assertFalse(String.valueOf(d).contains("4242"), "never a body or a message");
    assertFalse(String.valueOf(d).contains("ik_1.s"), "never the key");
  }

  @Test
  void env_warnings_reach_diagnostics_once() {
    Env.set("SUPERBASED_LOGS", "verbose");
    Superbased.init(online(InitOptions.builder()).build());
    Superbased.init(online(InitOptions.builder()).build());
    List<Object> ws = list(Superbased.diagnostics().get("warnings"));
    assertTrue(ws.stream().anyMatch(w -> String.valueOf(w).startsWith("SUPERBASED_LOGS='verbose'")), String.valueOf(ws));
    assertEquals(1, logs.stream().filter(l -> l.contains("SUPERBASED_LOGS='verbose'")).count(), "logged once");
  }

  @Test
  void re_init_resets_a_refused_signal() {
    answer = call -> call.url.endsWith("/v1/logs") ? raw(403, Map.of(), Map.of("error", "forbidden")) : raw(200, Map.of(), Map.of());
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    Logger.getLogger("com.acme").severe("boom");
    Superbased.flush();
    assertEquals("signal_refused", map(Superbased.diagnostics().get("collectors")).get("logs"));
    Superbased.init(online(InitOptions.builder().logs("errors")).build());
    assertEquals("on", map(Superbased.diagnostics().get("collectors")).get("logs"));
  }

  @Test
  void metrics_are_cumulative_and_go_to_the_gateway() {
    FakeAddon addon = new FakeAddon();
    Collectors.addonLoader = () -> addon;
    Env.set("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "delta");
    Superbased.init(online(InitOptions.builder().metrics("runtime").metricsInterval(Duration.ofSeconds(30))).build());
    assertNotNull(addon.exporter);
    for (io.opentelemetry.sdk.metrics.InstrumentType t : io.opentelemetry.sdk.metrics.InstrumentType.values()) {
      assertEquals(io.opentelemetry.sdk.metrics.data.AggregationTemporality.CUMULATIVE, addon.exporter.getAggregationTemporality(t));
    }
    assertEquals(Collectors.INSTANCE_ID, addon.resource.getAttribute(AttributeKey.stringKey("service.instance.id")));
    assertTrue(Superbased.flush());
    assertEquals(1L, num(Superbased.diagnostics().get("metrics_exports")));
    assertTrue(calls.stream().anyMatch(cl -> cl.url.equals(GATEWAY + "/v1/metrics")));
    Superbased.shutdown();
    assertEquals(1, addon.closes.get());
  }

  @Test
  void logs_are_redacted_by_the_mask_hook_end_to_end() {
    Superbased.init(
        online(InitOptions.builder().logs("errors").mask((v, k) -> String.valueOf(v).replace("4242", "####"))).build());
    Logger.getLogger("com.acme").log(Level.SEVERE, "card 4242 declined", new IllegalStateException("card 4242"));
    assertTrue(Superbased.flush());
    LogRecordData r = sent.get(0);
    assertEquals("card #### declined", body(r));
    assertEquals("card ####", attr(r, "exception.message"));
    assertFalse(attr(r, "exception.stacktrace").contains("4242"));
    Attributes a = r.getAttributes();
    assertEquals("java.lang.IllegalStateException", a.get(AttributeKey.stringKey("exception.type")));
  }

  static Map<String, Object> sorted(Map<String, Object> m) {
    return new TreeMap<>(m);
  }
}
