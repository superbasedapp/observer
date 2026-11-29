package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/**
 * Runs, usage limits, tool guards and token counting (AI gateway wave 2,
 * lane W2-RUN): the run_headers, run_start, usage_limits, tool_guard and
 * token_count cases of sdk/contract/ai-gateway-cases.json (Python, Go and
 * TypeScript run the same file), and the run control calls against a stub
 * gateway.
 */
@SuppressWarnings("unchecked")
class RunLimitsTest extends SdkTestBase {

  private static List<Map<String, Object>> cases(String key) throws Exception {
    List<Map<String, Object>> out = new ArrayList<>();
    for (Object o : (List<Object>) loadContract("ai-gateway-cases.json").get(key)) {
      out.add((Map<String, Object>) o);
    }
    return out;
  }

  private static String s(Object v) {
    return (String) v;
  }

  @Test
  void run_headers_contract_cases() throws Exception {
    List<Map<String, Object>> cases = cases("run_headers");
    assertTrue(cases.size() >= 10);
    for (Map<String, Object> c : cases) {
      String name = s(c.get("name"));
      Map<String, Object> want = (Map<String, Object>) c.get("want");
      if (want.containsKey("problem")) {
        RunLimits.ProblemException e = assertThrows(RunLimits.ProblemException.class, () -> RunLimits.runHeaders(s(c.get("run_id")), s(c.get("parent_run_id"))), name);
        assertEquals(want.get("problem"), e.problem(), name);
        continue;
      }
      assertEquals(want.get("headers"), RunLimits.runHeaders(s(c.get("run_id")), s(c.get("parent_run_id"))), name);
      RunLimits limiter = RunLimits.builder(UsageLimits.none()).runId(s(c.get("run_id"))).parentRunId(s(c.get("parent_run_id"))).build();
      assertEquals(want.get("headers"), limiter.headers(), name);
    }
  }

  @Test
  void run_start_contract_cases() throws Exception {
    List<Map<String, Object>> cases = cases("run_start");
    assertTrue(cases.size() >= 5);
    for (Map<String, Object> c : cases) {
      String name = s(c.get("name"));
      Map<String, Object> want = (Map<String, Object>) c.get("want");
      Map<String, Object> body = null;
      RuntimeException err = null;
      try {
        RunLimits run =
            RunLimits.builder(UsageLimits.fromMap((Map<String, Object>) c.get("limits"))).runId(s(c.get("run_id"))).parentRunId(s(c.get("parent_run_id"))).build();
        body = run.runStartBody(s(c.get("service")));
      } catch (RuntimeException e) {
        err = e;
      }
      if (want.containsKey("problem")) {
        RunLimits.ProblemException p = assertInstanceOf(RunLimits.ProblemException.class, err, name);
        assertEquals(want.get("problem"), p.problem(), name);
        continue;
      }
      assertNull(err, name);
      // Compared as parsed JSON values, not as text: written and read back.
      assertTrue(ToolGuard.jsonEqual(want.get("body"), Json.parse(Json.write(body))), name + ": " + Json.write(body));
    }
  }

  @Test
  void usage_limits_contract_cases() throws Exception {
    List<Map<String, Object>> cases = cases("usage_limits");
    assertTrue(cases.size() >= 8);
    for (Map<String, Object> c : cases) {
      String name = s(c.get("name"));
      Map<String, Object> want = (Map<String, Object>) c.get("want");
      AtomicLong now = new AtomicLong(5_000_000_000L);
      RunLimits limiter;
      try {
        limiter = RunLimits.builder(UsageLimits.fromMap((Map<String, Object>) c.get("limits"))).clock(now::get).build();
      } catch (RunLimits.ProblemException e) {
        assertEquals(want.get("problem"), e.problem(), name);
        continue;
      }
      assertFalse(want.containsKey("problem"), name + ": no problem raised");
      List<String> outcomes = new ArrayList<>();
      for (Object o : (List<Object>) c.get("ops")) {
        Map<String, Object> op = (Map<String, Object>) o;
        try {
          switch (s(op.get("op"))) {
            case "request":
              limiter.checkRequest(((Number) op.get("estimated_tokens")).longValue());
              break;
            case "record":
              limiter.record(((Number) op.get("tokens")).longValue(), ((Number) op.get("usd")).doubleValue());
              break;
            case "tool_call":
              limiter.checkToolCall();
              break;
            case "advance":
              now.addAndGet(Math.round(((Number) op.get("seconds")).doubleValue() * 1e9));
              break;
            default:
              throw new AssertionError("unknown op " + op.get("op"));
          }
          outcomes.add("ok");
        } catch (UsageLimitExceededException e) {
          assertFalse(e.getMessage().isEmpty(), name);
          outcomes.add(e.limit());
        }
      }
      assertEquals(want.get("outcomes"), outcomes, name);
    }
  }

  @Test
  void tool_guard_contract_cases() throws Exception {
    List<Map<String, Object>> cases = cases("tool_guard");
    assertTrue(cases.size() >= 10);
    for (Map<String, Object> c : cases) {
      String name = s(c.get("name"));
      Map<String, Object> want = (Map<String, Object>) c.get("want");
      ToolGuard guard;
      try {
        guard = ToolGuard.fromMaps((List<Map<String, Object>>) c.get("rules"));
      } catch (ToolGuard.RuleException e) {
        assertEquals(want.get("problem"), e.problem(), name);
        continue;
      }
      assertFalse(want.containsKey("problem"), name + ": no problem raised");
      List<Object> calls = (List<Object>) c.get("calls");
      List<Object> decisions = (List<Object>) want.get("decisions");
      assertEquals(decisions.size(), calls.size(), name);
      for (int i = 0; i < calls.size(); i++) {
        Map<String, Object> call = (Map<String, Object>) calls.get(i);
        Map<String, Object> w = (Map<String, Object>) decisions.get(i);
        ToolGuard.Decision d = guard.check(s(call.get("tool")), (Map<String, Object>) call.get("args"));
        String at = name + " call " + i;
        assertEquals(w.get("action"), d.action(), at);
        assertEquals(w.get("message"), d.message(), at);
        assertEquals(w.containsKey("result"), d.hasResult(), at);
        if (w.containsKey("result")) {
          assertTrue(ToolGuard.jsonEqual(w.get("result"), d.result()), at);
        }
      }
    }
  }

  @Test
  void tool_guard_run_acts_on_each_decision() {
    ToolGuard guard =
        new ToolGuard(
            List.of(
                ToolGuard.Rule.block("rm", "no deleting"),
                ToolGuard.Rule.substitute("weather", Map.of("temp_c", 21L)),
                ToolGuard.Rule.defer("email", "ask first"),
                ToolGuard.Rule.retry("sql", "add a LIMIT", 1),
                ToolGuard.Rule.block("shell", "not that").withArgs(Map.of("cmd", "rm -rf /"))));
    AtomicInteger ran = new AtomicInteger();
    assertEquals("ran", guard.run("search", Map.of("q", "x"), () -> { ran.incrementAndGet(); return "ran"; }));
    assertEquals(Map.of("temp_c", 21L), guard.run("weather", Map.of(), () -> "never"));
    ToolGuard.ToolBlockedException b = assertThrows(ToolGuard.ToolBlockedException.class, () -> guard.run("rm", null, () -> "never"));
    assertEquals("no deleting", b.toolMessage());
    assertEquals("rm", b.tool());
    assertEquals(ToolGuard.DEFER, assertThrows(ToolGuard.ToolDeferredException.class, () -> guard.run("email", Map.of(), () -> "never")).action());
    assertEquals("add a LIMIT", assertThrows(ToolGuard.ToolRetryException.class, () -> guard.run("sql", Map.of(), () -> "never")).toolMessage());
    assertEquals(ToolGuard.RETRY_LIMIT_MESSAGE, assertThrows(ToolGuard.ToolBlockedException.class, () -> guard.run("sql", Map.of(), () -> "never")).toolMessage());
    assertThrows(ToolGuard.ToolBlockedException.class, () -> guard.run("shell", Map.of("cmd", "rm -rf /", "cwd", "/"), () -> "never"));
    assertEquals("ok", guard.run("shell", Map.of("cmd", "ls"), () -> "ok"));
    assertEquals(1, ran.get(), "only allow runs the tool");
    assertThrows(ToolGuard.RuleException.class, () -> ToolGuard.Rule.retry("t", "m", 0));
    assertThrows(ToolGuard.RuleException.class, () -> ToolGuard.Rule.block("", "m"));
  }

  @Test
  void json_equality() {
    assertTrue(ToolGuard.jsonEqual(Json.parse("{\"a\":[1,{\"b\":null}],\"c\":\"x\"}"), Json.parse("{\"c\":\"x\",\"a\":[1.0,{\"b\":null}]}")));
    assertTrue(ToolGuard.jsonEqual(1L, 1.0));
    assertTrue(ToolGuard.jsonEqual(1, 1L));
    assertFalse(ToolGuard.jsonEqual("1", 1L));
    assertFalse(ToolGuard.jsonEqual(List.of(1L, 2L), List.of(2L, 1L)));
    assertFalse(ToolGuard.jsonEqual(Map.of("a", 1L), Map.of("a", 1L, "b", 2L)));
    assertFalse(ToolGuard.jsonEqual(null, Map.of()));
    assertFalse(ToolGuard.jsonEqual(true, 1L));
  }

  @Test
  void token_table_is_the_contracts() throws Exception {
    Map<String, Object> tc = (Map<String, Object>) loadContract("ai-gateway-cases.json").get("token_count");
    List<Object> classes = (List<Object>) tc.get("classes");
    assertEquals(classes.size(), TokenTable.NAMES.length);
    assertEquals(classes.size(), TokenTable.PER_RUNE.length);
    for (int i = 0; i < classes.size(); i++) {
      Map<String, Object> c = (Map<String, Object>) classes.get(i);
      assertEquals(c.get("name"), TokenTable.NAMES[i]);
      assertEquals(((Number) c.get("per_rune")).doubleValue(), TokenTable.PER_RUNE[i], 0.0);
    }
    List<Object> ranges = (List<Object>) tc.get("ranges");
    assertEquals(ranges.size() * 3, TokenTable.RANGES.length);
    for (int i = 0; i < ranges.size(); i++) {
      List<Object> r = (List<Object>) ranges.get(i);
      for (int k = 0; k < 3; k++) {
        assertEquals(((Number) r.get(k)).intValue(), TokenTable.RANGES[i * 3 + k], "range " + i);
      }
    }
    assertEquals(List.of(TokenCount.BYTES4, TokenCount.SCRIPT), tc.get("estimators"));
    assertEquals(0L, tc.get("tolerance_tokens"));
  }

  @Test
  void token_count_contract_cases() throws Exception {
    Map<String, Object> tc = (Map<String, Object>) loadContract("ai-gateway-cases.json").get("token_count");
    List<Object> cases = (List<Object>) tc.get("cases");
    assertTrue(cases.size() >= 10);
    for (Object o : cases) {
      Map<String, Object> c = (Map<String, Object>) o;
      String name = s(c.get("name"));
      String text = s(c.get("text"));
      byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
      for (String est : List.of(TokenCount.BYTES4, TokenCount.SCRIPT)) {
        long want = ((Number) c.get(est)).longValue();
        assertEquals(want, TokenCount.count(text, est), name + " " + est);
        assertEquals(want, TokenCount.countBody(bytes, est), name + " " + est + " (bytes)");
        assertEquals(want, TokenCount.countBody(text, est), name + " " + est + " (string body)");
      }
      long bytes4 = ((Number) c.get("bytes4")).longValue();
      assertEquals(bytes4, TokenCount.count(text), name + " default");
      assertEquals(bytes4, TokenCount.count(text, "nonesuch"), name + " unknown estimator");
    }
  }

  @Test
  void invalid_utf8_and_lone_surrogates_count_one_each() {
    assertEquals(4, TokenCount.countBody(new byte[] {(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff}, TokenCount.SCRIPT));
    assertEquals(3, TokenCount.countBody(new byte[] {(byte) 0xed, (byte) 0xa0, (byte) 0x80}, TokenCount.SCRIPT));
    assertEquals(2, TokenCount.countBody(new byte[] {(byte) 0xe4, (byte) 0xbd}, TokenCount.SCRIPT));
    assertEquals(3, TokenCount.count("\ud800\ud800a", TokenCount.SCRIPT));
    assertEquals(3, TokenCount.count("🚀", TokenCount.SCRIPT), "a surrogate pair is one emoji");
    assertEquals(1, TokenCount.count("\ud800aaaa", TokenCount.BYTES4));
  }

  @Test
  void check_request_counts_the_estimate_and_gives_the_run_headers() {
    RunLimits run = RunLimits.builder(UsageLimits.builder().tokens(100).iterations(3).build()).runId("job-7").parentRunId("parent-1").build();
    run.checkRequest(TokenCount.count("hello world", TokenCount.SCRIPT));
    run.record(90, 0.01);
    UsageLimitExceededException e = assertThrows(UsageLimitExceededException.class, () -> run.checkRequest(20));
    assertEquals(UsageLimitExceededException.TOKENS, e.limit());
    assertEquals(1, run.requests());
    assertEquals(90, run.tokens());
    assertEquals(0.01, run.usd(), 0.0);
    assertEquals(Map.of("X-SBO-Run-Id", "job-7", "X-SBO-Parent-Run-Id", "parent-1"), run.headers());
    assertEquals(RunLimits.BAD_LIMIT, assertThrows(RunLimits.ProblemException.class, () -> UsageLimits.builder().usd(Double.NaN).build()).problem());
    assertEquals(RunLimits.BAD_LIMIT, assertThrows(RunLimits.ProblemException.class, () -> UsageLimits.fromMap(Map.of("iterations", "3"))).problem());
    assertEquals(RunLimits.BAD_RUN_ID, assertThrows(RunLimits.ProblemException.class, () -> new RunLimits(UsageLimits.none()).runStartBody("svc")).problem());
  }

  private static Map<String, Object> view() {
    Map<String, Object> caps = new LinkedHashMap<>();
    caps.put("requests", 20L);
    caps.put("usd", 0.5);
    caps.put("tokens", null);
    caps.put("wall_clock_seconds", 300L);
    Map<String, Object> v = new LinkedHashMap<>();
    v.put("run_id", "job-7");
    v.put("parent_run_id", "parent-1");
    v.put("service", "checkout-api");
    v.put("depth", 1L);
    v.put("caps", caps);
    v.put("used", Map.of("requests", 2L, "usd", 0.012, "tokens", 840L));
    v.put("held", Map.of("usd", 0.001, "tokens", 100L));
    v.put("started_at", "2026-11-26T10:00:00Z");
    v.put("deadline_at", "2026-11-26T10:05:00Z");
    v.put("killed_at", null);
    v.put("kill_reason", null);
    v.put("state", "open");
    return v;
  }

  @Test
  void start_get_and_kill_over_the_sdk_control_api() throws Exception {
    try (Stub stub = new Stub()) {
      Superbased.init(InitOptions.builder().destination("online").orgUrl(stub.url).apiKey("sk-test").exporter(InMemorySpanExporter.create()).build());
      stub.route("POST", "/v1/sdk/runs", r -> new Stub.Answer(201, Map.of("run", view()), Map.of()));
      Map<String, Object> other = view();
      other.put("run_id", "job:7");
      stub.route("GET", "/v1/sdk/runs/job%3A7", r -> new Stub.Answer(200, Map.of("run", other), Map.of()));
      stub.route("POST", "/v1/sdk/runs/job-7/kill", r -> new Stub.Answer(200, Map.of("killed", List.of("job-7", "child-1")), Map.of()));
      stub.route("GET", "/v1/sdk/runs/missing", r -> new Stub.Answer(404, Map.of("error", "not_found", "message", "no such run"), Map.of()));

      RunLimits run =
          RunLimits.builder(UsageLimits.builder().iterations(20).toolCalls(9).usd(0.5).wallClockSeconds(299.5).build()).runId("job-7").parentRunId("parent-1").build();
      Runs.RunView v = Runs.start(run, "checkout-api");
      assertEquals("job-7", v.runId());
      assertEquals("parent-1", v.parentRunId());
      assertEquals("checkout-api", v.service());
      assertEquals(1, v.depth());
      assertEquals(20L, v.capRequests());
      assertEquals(0.5, v.capUsd());
      assertNull(v.capTokens());
      assertEquals(300L, v.capWallClockSeconds());
      assertEquals(2, v.usedRequests());
      assertEquals(0.012, v.usedUsd(), 0.0);
      assertEquals(840, v.usedTokens());
      assertEquals(0.001, v.heldUsd(), 0.0);
      assertEquals(100, v.heldTokens());
      assertEquals("2026-11-26T10:00:00Z", v.startedAt());
      assertEquals("2026-11-26T10:05:00Z", v.deadlineAt());
      assertNull(v.killedAt());
      assertNull(v.killReason());
      assertEquals("open", v.state());
      Stub.Req start = stub.requests.get(stub.requests.size() - 1);
      assertEquals("POST", start.method);
      assertEquals("Bearer sk-test", start.headers.get("authorization"));
      assertTrue(
          ToolGuard.jsonEqual(
              Json.parse("{\"service\":\"checkout-api\",\"run_id\":\"job-7\",\"parent_run_id\":\"parent-1\",\"caps\":{\"requests\":20,\"usd\":0.5,\"wall_clock_seconds\":300}}"),
              start.body),
          String.valueOf(start.body));

      assertEquals("job:7", Runs.get("checkout api/v2", "job:7").runId());
      Stub.Req get = stub.requests.get(stub.requests.size() - 1);
      assertEquals("GET", get.method);
      assertEquals("/v1/sdk/runs/job%3A7", get.bare());
      assertEquals("service=checkout+api%2Fv2", get.query());

      assertEquals(List.of("job-7", "child-1"), Runs.kill("checkout-api", "job-7", "runaway loop"));
      Stub.Req kill = stub.requests.get(stub.requests.size() - 1);
      assertEquals("POST", kill.method);
      assertEquals(Map.of("service", "checkout-api", "reason", "runaway loop"), kill.body);

      Runs.RunControlException e = assertThrows(Runs.RunControlException.class, () -> Runs.get("checkout-api", "missing"));
      assertEquals(404, e.status());
      assertEquals("not_found", e.code());
      int before = stub.requests.size();
      assertEquals(RunLimits.BAD_SERVICE, assertThrows(RunLimits.ProblemException.class, () -> Runs.kill("", "job-7", "")).problem());
      assertEquals(RunLimits.BAD_RUN_ID, assertThrows(RunLimits.ProblemException.class, () -> Runs.get("svc", "a/b")).problem());
      assertEquals(RunLimits.BAD_SERVICE, assertThrows(RunLimits.ProblemException.class, () -> Runs.start(RunLimits.builder(UsageLimits.none()).runId("x").build(), "")).problem());
      assertEquals(before, stub.requests.size(), "no call for a bad input");
    }
  }

  @Test
  void run_control_needs_the_organization() {
    Superbased.init(InitOptions.builder().destination("local").exporter(InMemorySpanExporter.create()).build());
    Runs.RunControlException e = assertThrows(Runs.RunControlException.class, () -> Runs.get("svc", "job-7"));
    assertEquals("no_target", e.code());
    assertNotNull(e.getMessage());
  }
}
