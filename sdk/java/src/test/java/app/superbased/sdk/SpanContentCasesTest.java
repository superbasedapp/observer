package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.TraceFlags;
import io.opentelemetry.api.trace.TraceState;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.testing.trace.TestSpanData;
import io.opentelemetry.sdk.trace.data.EventData;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.data.StatusData;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * sdk/contract/span-content-cases.json: what leaves on an error span with
 * captureContent off (SDKLOG-5). Python, TypeScript and Go run the same file;
 * tests/sdkcontract pins it to the server.
 */
@SuppressWarnings("unchecked")
class SpanContentCasesTest extends SdkTestBase {
  private static final String LANG = "java";
  private static final String EXC_TYPE = "exception.type";
  private static final String EXC_MESSAGE = "exception.message";
  private static final String EXC_STACK = "exception.stacktrace";

  private InMemorySpanExporter mem;

  static Map<String, Object> data() throws IOException {
    return loadContract("span-content-cases.json");
  }

  static Stream<String> keyCases() throws IOException {
    return ((List<Map<String, Object>>) ((Map<String, Object>) data().get("error_text_keys")).get("cases")).stream().map(c -> (String) c.get("key"));
  }

  static Stream<String> spanCases() throws IOException {
    return ((List<Map<String, Object>>) ((Map<String, Object>) data().get("cases")).get("list")).stream().map(c -> (String) c.get("name"));
  }

  @Test
  void word_lists_are_the_contracts() throws IOException {
    Map<String, Object> w = (Map<String, Object>) data().get("error_text_keys");
    List<Map<String, Object>> words = new ArrayList<>();
    for (Pipeline.FreeTextWord f : Pipeline.FREE_TEXT_WORDS) {
      words.add(Map.of("word", f.word(), "suffix", f.suffix()));
    }
    assertEquals(w.get("free_text_words"), words);
    assertEquals(w.get("stack_words"), Pipeline.STACK_WORDS);
    assertEquals(w.get("error_word_prefixes"), Pipeline.ERROR_WORD_PREFIXES);
    assertEquals(w.get("error_words"), Pipeline.ERROR_WORDS);
  }

  @ParameterizedTest
  @MethodSource("keyCases")
  void error_text_key(String key) throws IOException {
    Map<String, Object> c =
        ((List<Map<String, Object>>) ((Map<String, Object>) data().get("error_text_keys")).get("cases"))
            .stream().filter(x -> key.equals(x.get("key"))).findFirst().orElseThrow();
    assertEquals(c.get("drop"), Pipeline.isErrorTextKey(key), key);
  }

  private static RuntimeException error(Map<String, Object> c, String frameLine) {
    String message = ((String) c.getOrDefault("message", "")).replace("{frame_line}", frameLine);
    if (c.get("cause") != null) {
      return new IllegalStateException(message, new IOException((String) c.get("cause")));
    }
    return new IllegalStateException(message);
  }

  private static String statusText(Map<String, Object> c, Throwable err) {
    String t = (String) c.getOrDefault("status_text", "");
    if (err != null) {
      t = t.replace("{type}", err.getClass().getSimpleName()).replace("{message}", String.valueOf(err.getMessage()));
    }
    return t;
  }

  private static Attributes attrs(Map<String, Object> m) {
    AttributesBuilder b = Attributes.builder();
    for (Map.Entry<String, Object> e : m.entrySet()) {
      Object v = e.getValue();
      if (v instanceof Number) {
        b.put(e.getKey(), ((Number) v).longValue());
      } else {
        b.put(e.getKey(), String.valueOf(v));
      }
    }
    return b.build();
  }

  private static void decorate(Span span, Map<String, Object> c) {
    if (c.get("error_type") != null) {
      span.setAttribute("error.type", (String) c.get("error_type"));
    }
    span.setAllAttributes(attrs((Map<String, Object>) c.getOrDefault("attributes", Map.of())));
    Map<String, Object> ev = (Map<String, Object>) c.get("event");
    if (ev != null) {
      span.addEvent((String) ev.get("name"), attrs((Map<String, Object>) ev.get("attributes")));
    }
  }

  private Object[] run(Map<String, Object> c, Map<String, Object> data) {
    mem = InMemorySpanExporter.create();
    InitOptions.Builder b = InitOptions.builder().exporter(mem).destination("local").captureContent((Boolean) c.get("capture_content"));
    if (Boolean.TRUE.equals(c.get("mask"))) {
      b.mask((v, k) -> "MASKED");
    }
    Superbased.init(b.build());
    String source = (String) c.get("source");
    RuntimeException err = source.equals("app_status") ? null : error(c, (String) ((Map<String, Object>) data.get("frame_lines")).get(LANG));
    if (source.equals("sdk")) {
      assertThrows(
          IllegalStateException.class,
          () ->
              Superbased.span("case")
                  .run(
                      s -> {
                        decorate(s.span(), c);
                        throw err;
                      }));
    } else if (source.equals("instrumentation")) {
      Span span = Superbased.tracerProvider().get("contract.instrumentation").spanBuilder("case").startSpan();
      decorate(span, c);
      span.recordException(err);
      span.setStatus(StatusCode.ERROR, statusText(c, err));
      span.end();
    } else {
      try (SbSpan s = Superbased.span("case").start()) {
        decorate(s.span(), c);
        s.span().setStatus(StatusCode.ERROR, statusText(c, null));
      }
    }
    Superbased.flush(Duration.ofSeconds(5));
    List<SpanData> got = mem.getFinishedSpanItems().stream().filter(s -> s.getName().equals("case")).toList();
    assertEquals(1, got.size());
    return new Object[] {got.get(0), err};
  }

  private static List<String> texts(SpanData span) {
    List<String> out = new ArrayList<>(List.of(span.getName(), span.getStatus().getDescription()));
    span.getAttributes().forEach((k, v) -> out.addAll(List.of(k.getKey(), String.valueOf(v))));
    for (EventData ev : span.getEvents()) {
      out.add(ev.getName());
      ev.getAttributes().forEach((k, v) -> out.addAll(List.of(k.getKey(), String.valueOf(v))));
    }
    return out;
  }

  private static String str(Attributes a, String key) {
    return a.get(AttributeKey.stringKey(key));
  }

  @ParameterizedTest
  @MethodSource("spanCases")
  void span_case(String name) throws IOException {
    Map<String, Object> data = data();
    Map<String, Object> c =
        ((List<Map<String, Object>>) ((Map<String, Object>) data.get("cases")).get("list"))
            .stream().filter(x -> name.equals(x.get("name"))).findFirst().orElseThrow();
    Map<String, Object> want = (Map<String, Object>) c.get("want");
    Object[] r = run(c, data);
    SpanData span = (SpanData) r[0];
    Throwable err = (Throwable) r[1];
    List<EventData> exc = span.getEvents().stream().filter(e -> e.getName().equals("exception")).toList();
    if (want.get("absent_text") != null) {
      String s = (String) want.get("absent_text");
      assertEquals(List.of(), texts(span).stream().filter(t -> t.contains(s)).toList());
    }
    assertEquals(StatusCode.ERROR, span.getStatus().getStatusCode());
    String desc = span.getStatus().getDescription();
    switch ((String) want.get("status")) {
      case "exception_type" -> assertEquals(str(exc.get(0).getAttributes(), EXC_TYPE), desc);
      case "error_type" -> assertEquals(c.get("error_type"), desc);
      case "absent" -> assertEquals("", desc);
      default ->
          assertEquals(
              c.get("source").equals("sdk") ? err.getClass().getSimpleName() + ": " + err.getMessage() : statusText(c, err), desc);
    }
    if (Boolean.TRUE.equals(want.get("exception_event"))) {
      assertFalse(exc.isEmpty());
      for (EventData e : exc) {
        String type = str(e.getAttributes(), EXC_TYPE);
        assertNotNull(type);
        assertEquals(null, str(e.getAttributes(), EXC_MESSAGE));
        // text_rule: the type, then the frames under the head, nothing else.
        String stack = str(e.getAttributes(), EXC_STACK);
        if (stack != null) {
          String[] lines = stack.split("\n");
          assertEquals(type, lines[0]);
          for (int i = 1; i < lines.length; i++) {
            assertTrue(lines[i].matches("^\\s+(?:at \\S.*|\\.\\.\\. \\d+ (?:more|common frames omitted))$"), stack);
          }
        }
      }
    }
    for (String k : (List<String>) want.getOrDefault("dropped", List.of())) {
      assertFalse(span.getAttributes().asMap().keySet().stream().anyMatch(x -> x.getKey().equals(k)), k);
    }
    Map<String, Object> sent = (Map<String, Object>) c.getOrDefault("attributes", Map.of());
    for (String k : (List<String>) want.getOrDefault("kept", List.of())) {
      Object v = Attr.get(span.getAttributes(), k);
      Object w = k.equals("error.type") && !sent.containsKey(k) ? c.get("error_type") : sent.get(k);
      assertEquals(w instanceof Number ? ((Number) w).longValue() : w, v, k);
    }
    Map<String, Object> ev = (Map<String, Object>) c.get("event");
    if (ev != null) {
      EventData e = span.getEvents().stream().filter(x -> x.getName().equals(ev.get("name"))).findFirst().orElseThrow();
      for (String k : (List<String>) want.getOrDefault("event_dropped", List.of())) {
        assertEquals(null, Attr.get(e.getAttributes(), k), k);
      }
      for (String k : (List<String>) want.getOrDefault("event_kept", List.of())) {
        Object w = ((Map<String, Object>) ev.get("attributes")).get(k);
        assertEquals(w instanceof Number ? ((Number) w).longValue() : w, Attr.get(e.getAttributes(), k), k);
      }
    }
    if (Boolean.TRUE.equals(want.get("untouched"))) {
      Attributes e = exc.get(0).getAttributes();
      assertEquals(err.getMessage(), str(e, EXC_MESSAGE));
      assertTrue(str(e, EXC_STACK).contains(err.getMessage()));
    }
  }

  /** A finished span from a sample. */
  private static SpanData sampleSpan(Map<String, Object> s) {
    List<EventData> events = new ArrayList<>();
    for (Map<String, Object> e : (List<Map<String, Object>>) s.get("events")) {
      Attributes a = attrs((Map<String, Object>) e.get("attributes"));
      events.add(EventData.create(1, (String) e.get("name"), a, a.size()));
    }
    Map<String, Object> st = (Map<String, Object>) s.get("status");
    Attributes a = attrs((Map<String, Object>) s.get("attributes"));
    return TestSpanData.builder()
        .setName("sample")
        .setKind(SpanKind.INTERNAL)
        .setSpanContext(SpanContext.create("0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331", TraceFlags.getSampled(), TraceState.getDefault()))
        .setStartEpochNanos(1)
        .setEndEpochNanos(2)
        .setHasEnded(true)
        .setAttributes(a)
        .setTotalAttributeCount(a.size())
        .setEvents(events)
        .setTotalRecordedEvents(events.size())
        .setStatus(StatusData.create(StatusCode.valueOf((String) st.get("code")), (String) st.get("description")))
        .build();
  }

  private static Pipeline pipeline(boolean captureContent) {
    return new Pipeline(captureContent, 0, null, null, null, List.of());
  }

  @Test
  void the_language_sample() throws IOException {
    Map<String, Object> s = (Map<String, Object>) ((Map<String, Object>) data().get("samples")).get(LANG);
    Map<String, Object> on = (Map<String, Object>) s.get("on");
    Map<String, Object> off = (Map<String, Object>) s.get("off");
    SpanData out = pipeline(false).applyContentRules(sampleSpan(on));
    assertEquals(attrs((Map<String, Object>) off.get("attributes")), out.getAttributes());
    List<Map<String, Object>> wantEvents = (List<Map<String, Object>>) off.get("events");
    assertEquals(wantEvents.size(), out.getEvents().size());
    for (int i = 0; i < wantEvents.size(); i++) {
      assertEquals(wantEvents.get(i).get("name"), out.getEvents().get(i).getName());
      assertEquals(attrs((Map<String, Object>) wantEvents.get(i).get("attributes")), out.getEvents().get(i).getAttributes());
    }
    Map<String, Object> st = (Map<String, Object>) off.get("status");
    assertEquals(StatusCode.valueOf((String) st.get("code")), out.getStatus().getStatusCode());
    assertEquals(st.get("description"), out.getStatus().getDescription());
    // Content on: the very same span.
    SpanData same = sampleSpan(on);
    assertSame(same, pipeline(true).applyContentRules(same));
  }

  @Test
  void a_span_the_rules_cannot_process_leaves_without_status_text() throws IOException {
    Map<String, Object> on = (Map<String, Object>) ((Map<String, Object>) ((Map<String, Object>) data().get("samples")).get(LANG)).get("on");
    SpanData good = sampleSpan(on);
    SpanData bad =
        new io.opentelemetry.sdk.trace.data.DelegatingSpanData(good) {
          private int reads;

          @Override
          public List<EventData> getEvents() {
            if (reads++ == 0) {
              throw new IllegalStateException("boom");
            }
            return super.getEvents();
          }
        };
    SpanData out = pipeline(false).applyContentRules(bad);
    assertEquals(StatusCode.ERROR, out.getStatus().getStatusCode());
    assertEquals("", out.getStatus().getDescription());
    assertTrue(out.getEvents().isEmpty());
    assertFalse(out.getAttributes().asMap().keySet().stream().anyMatch(k -> Pipeline.isErrorTextKey(k.getKey())));
  }

  @Test
  void an_experiment_posts_the_type_alone() throws Exception {
    String sentinel = (String) data().get("sentinel");
    try (Stub stub = new Stub()) {
      List<Map<String, Object>> posted = new ArrayList<>();
      stub.route("POST", "/api/obs/eval/datasets", Map.of("dataset", Map.of("id", "9")));
      stub.route("POST", "/api/obs/eval/datasets/9/items", Map.of("version", 2, "item_ids", List.of("i1")));
      stub.route("POST", "/api/obs/eval/experiments", q -> new Stub.Answer(201, Map.of("id", "run1", "snapshot_version", 2), null));
      stub.route("GET", "/api/obs/eval/datasets/9/items", Map.of("items", List.of(Map.of("item_id", "i1", "client_id", "a", "input", "x")), "next_cursor", ""));
      stub.route(
          "POST",
          "/api/obs/eval/experiments/run1/results",
          q -> {
            synchronized (posted) {
              posted.addAll((List<Map<String, Object>>) q.json().get("results"));
            }
            return new Stub.Answer(200, Map.of("accepted", 1), null);
          });
      stub.route("GET", "/api/obs/eval/experiments/run1", Map.of("total", 1));
      mem = InMemorySpanExporter.create();
      Superbased.init(InitOptions.builder().exporter(mem).destination("local").nodeUrl(stub.url).captureContent(false).build());
      ExperimentResult r =
          Superbased.runExperiment(
              List.of(Map.of("id", "a", "input", "x")),
              ExperimentOptions.builder()
                  .inputTask(
                      in -> {
                        throw new IllegalStateException("card " + sentinel + " declined");
                      })
                  .datasetName("d")
                  .name("e")
                  .build());
      assertTrue(r.items().get(0).error().contains(sentinel), "the caller's own result keeps the message");
      assertEquals(1, posted.size());
      assertEquals("IllegalStateException", posted.get(0).get("error"));
      Superbased.flush(Duration.ofSeconds(5));
      SpanData span = mem.getFinishedSpanItems().stream().filter(s -> s.getName().equals("experiment e")).findFirst().orElseThrow();
      assertEquals(List.of(), texts(span).stream().filter(t -> t.contains(sentinel)).toList());
      assertEquals("java.lang.IllegalStateException", span.getStatus().getDescription());
    }
  }
}
