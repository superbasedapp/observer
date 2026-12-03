package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * App approvals (lane W3-APPROVALS, gap row C3): sdk/contract/approval-cases.json
 * through admit's defer options and {@link Approvals}. The defer fields go to
 * the organization's admit route only; the 202 defer answer is a verdict;
 * {@link Approvals#waitFor} never throws; a second consume is a verdict.
 */
@SuppressWarnings("unchecked")
class ApprovalsTest extends SdkTestBase {
  private Map<String, Object> c;
  private Approvals.Sleeper savedSleeper;

  @BeforeEach
  void load() throws Exception {
    assumeTrue(Files.exists(contractDir().resolve("approval-cases.json")), "sdk/contract is not present");
    c = loadContract("approval-cases.json");
    savedSleeper = Approvals.sleeper;
  }

  @AfterEach
  void restore() {
    if (savedSleeper != null) {
      Approvals.sleeper = savedSleeper;
    }
  }

  private Map<String, Object> section(String name) {
    return (Map<String, Object>) c.get(name);
  }

  private List<Map<String, Object>> rows(String name) {
    return (List<Map<String, Object>>) c.get(name);
  }

  private static Map<String, Object> obj(Object o) {
    return (Map<String, Object>) o;
  }

  private static Map<String, String> headers(Object o) {
    Map<String, String> out = new LinkedHashMap<>();
    if (o != null) {
      for (Map.Entry<String, Object> e : obj(o).entrySet()) {
        out.put(e.getKey(), String.valueOf(e.getValue()));
      }
    }
    return out;
  }

  /** The contract's admit options (wire names) onto an AdmitOptions builder. */
  private AdmitOptions.Builder withDefer(AdmitOptions.Builder b) {
    Map<String, Object> o = obj(section("admit_request").get("options"));
    return b.tool((String) o.get("tool")).args(obj(o.get("args"))).runId((String) o.get("run_id")).reviewer((String) o.get("reviewer")).defer(Boolean.TRUE.equals(o.get("defer")));
  }

  /** The contract's call (wire names) as an ApprovalCall. */
  private static ApprovalCall callOf(Map<String, Object> call, boolean withReviewer) {
    ApprovalCall.Builder b =
        ApprovalCall.builder().tool((String) call.get("tool")).args(obj(call.get("args"))).service((String) call.get("service")).runId((String) call.get("run_id"));
    if (withReviewer) {
      b.reviewer((String) call.get("reviewer"));
    }
    return b.build();
  }

  /** The verdict by the contract's wire names (numbers as JSON parses them). */
  private static Map<String, Object> wire(Verdict v) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("allowed", v.allowed());
    m.put("decision", v.decision());
    m.put("code", v.code());
    m.put("approval_id", v.approvalId());
    m.put("approval_status", v.approvalStatus());
    m.put("retry_after_ms", v.retryAfterMs());
    m.put("expires_at", v.expiresAt());
    m.put("reason", v.reason());
    return m;
  }

  private static void assertVerdict(Verdict v, Object expect, String what) {
    Map<String, Object> got = wire(v);
    for (Map.Entry<String, Object> e : obj(expect).entrySet()) {
      assertEquals(e.getValue(), got.get(e.getKey()), what + ": " + e.getKey());
    }
  }

  private static void assertApproval(Approval a, Object expect, String what) {
    assertEquals(obj(expect), a.toMap(), what);
  }

  private static void online(Stub gw) {
    Superbased.init(InitOptions.builder().destination("online").orgUrl(gw.url).apiKey("ik_1.s").exporter(InMemorySpanExporter.create()).build());
  }

  private static final Map<String, Object> ALLOW = Map.of("allowed", true, "decision", "allow", "mode", "enforce");

  // --- admit: the defer options and the additive verdict fields ------------------------------

  @Test
  void defer_202_is_a_verdict_carrying_the_approval() throws Exception {
    Map<String, Object> d = section("defer_202");
    try (Stub gw = new Stub()) {
      gw.route("POST", "/v1/sdk/admit", r -> new Stub.Answer(((Number) d.get("status")).intValue(), d.get("body"), headers(d.get("headers"))));
      Verdict v = Superbased.admit("please refund o-1", withDefer(AdmitOptions.builder().orgUrl(gw.url).apiKey("ik_1.s")).build());
      assertVerdict(v, d.get("expect"), "defer_202");
      assertEquals(202, v.httpStatus());
      assertEquals("", v.degraded());
      assertEquals(obj(d.get("body")).get("verdict_id"), v.verdictId());
      Stub.Req r = gw.paths("/v1/sdk/admit").get(0);
      assertEquals("Bearer ik_1.s", r.headers.get("authorization"));
      for (Map.Entry<String, Object> e : obj(section("admit_request").get("body_fields")).entrySet()) {
        assertEquals(e.getValue(), r.json().get(e.getKey()), "body " + e.getKey());
      }
      // P7: the org admit carries this process's instance id.
      assertEquals(AdmitRoute.instanceId(), r.json().get("instance_id"));
      assertTrue(((String) r.json().get("instance_id")).matches("[0-9a-f]{16}"));
    }
  }

  @Test
  void park_unavailable_answers_the_ask_as_without_defer() throws Exception {
    Map<String, Object> p = section("park_unavailable");
    try (Stub gw = new Stub()) {
      gw.route("POST", "/v1/sdk/admit", r -> new Stub.Answer(((Number) p.get("status")).intValue(), p.get("body"), null));
      Verdict v = Superbased.admit("please refund o-1", withDefer(AdmitOptions.builder().orgUrl(gw.url).apiKey("ik_1.s")).build());
      assertVerdict(v, p.get("expect"), "park_unavailable");
      assertFalse(v.allowed());
    }
  }

  @Test
  void verdict_fields_are_empty_when_absent() throws Exception {
    try (Stub gw = new Stub()) {
      gw.reply(ALLOW);
      Verdict v = Superbased.admit("hi", AdmitOptions.builder().orgUrl(gw.url).apiKey("ik_1.s").build());
      gw.reply("nope", 500, null);
      Verdict d = Superbased.admit("hi", AdmitOptions.builder().orgUrl(gw.url).apiKey("ik_1.s").build());
      for (Map<String, Object> row : rows("verdict_fields")) {
        String method = ((String) row.get("java")).replace("()", "");
        Object got = Verdict.class.getMethod(method).invoke(v);
        assertTrue("".equals(got) || Long.valueOf(0).equals(got), method + " is empty");
        Object gotDegraded = Verdict.class.getMethod(method).invoke(d);
        assertTrue("".equals(gotDegraded) || Long.valueOf(0).equals(gotDegraded), "degraded " + method);
        assertTrue(v.toMap().containsKey((String) row.get("wire")), "toMap " + row.get("wire"));
      }
    }
  }

  @Test
  void admit_request_omits_unset_fields_and_reaches_an_explicit_org_endpoint() throws Exception {
    List<String> omitted = (List<String>) section("admit_request").get("omitted_when_unset");
    try (Stub gw = new Stub()) {
      gw.reply(ALLOW);
      Superbased.admit("hi", AdmitOptions.builder().orgUrl(gw.url).apiKey("ik_1.s").build());
      Superbased.admit("hi", AdmitOptions.builder().orgUrl(gw.url).apiKey("ik_1.s").tool("").runId("").defer(false).build());
      for (Stub.Req r : gw.paths("/v1/sdk/admit")) {
        for (String k : omitted) {
          assertFalse(r.json().containsKey(k), k + " sent unset");
        }
      }
      Superbased.admit("hi", AdmitOptions.builder().orgUrl(gw.url).apiKey("ik_1.s").tool("refund").build());
      List<String> sent = new ArrayList<>();
      for (String k : omitted) {
        if (gw.paths("/v1/sdk/admit").get(2).json().containsKey(k)) {
          sent.add(k);
        }
      }
      assertEquals(List.of("tool"), sent);
      Superbased.admit("hi", withDefer(AdmitOptions.builder().endpoint(gw.url + "/v1/sdk/admit").apiKey("ik_1.s")).build());
      for (Map.Entry<String, Object> e : obj(section("admit_request").get("body_fields")).entrySet()) {
        assertEquals(e.getValue(), gw.paths("/v1/sdk/admit").get(3).json().get(e.getKey()), "explicit org endpoint " + e.getKey());
      }
    }
  }

  @Test
  void defer_fields_never_go_to_a_machine() throws Exception {
    List<String> never = (List<String>) section("admit_request").get("never_sent_to_machine_route");
    try (Stub machine = new Stub()) {
      machine.reply(ALLOW);
      String check = machine.url + Destination.ADMISSION_PATH;
      Superbased.admit("hi", withDefer(AdmitOptions.builder().endpoint(check)).build());
      Env.set("SUPERBASED_ADMISSION_ENDPOINT", check);
      Superbased.admit("hi", withDefer(AdmitOptions.builder()).build());
      Env.set("SUPERBASED_ADMISSION_ENDPOINT", null);
      Superbased.init(InitOptions.builder().destination("local").nodeUrl(machine.url).exporter(InMemorySpanExporter.create()).build());
      Superbased.admit("hi", withDefer(AdmitOptions.builder()).build());
      int posts = 0;
      for (Stub.Req r : machine.paths(Destination.ADMISSION_PATH)) {
        if (!"POST".equals(r.method)) {
          continue;
        }
        posts++;
        assertEquals("hi", r.json().get("text"));
        for (String k : never) {
          assertFalse(r.json().containsKey(k), k + " sent to the machine");
        }
      }
      assertEquals(3, posts);
    }
  }

  @Test
  void org_mode_off_under_both_sends_the_machine_none() throws Exception {
    List<String> never = (List<String>) section("admit_request").get("never_sent_to_machine_route");
    try (Stub gw = new Stub();
        Stub machine = new Stub()) {
      gw.reply(Map.of("allowed", true, "decision", "allow", "mode", "off"));
      machine.reply(Map.of("allowed", false, "decision", "deny", "mode", "enforce"));
      Superbased.init(InitOptions.builder().destination("both").orgUrl(gw.url).apiKey("ik_1.s").nodeUrl(machine.url).exporter(InMemorySpanExporter.create()).build());
      Verdict v = Superbased.admit("hi", withDefer(AdmitOptions.builder()).build());
      assertEquals("deny", v.decision(), "the machine decided");
      Stub.Req org = gw.paths("/v1/sdk/admit").get(0);
      for (Map.Entry<String, Object> e : obj(section("admit_request").get("body_fields")).entrySet()) {
        assertEquals(e.getValue(), org.json().get(e.getKey()), "org body " + e.getKey());
      }
      Stub.Req m = machine.paths(Destination.ADMISSION_PATH).get(0);
      for (String k : never) {
        assertFalse(m.json().containsKey(k), k + " sent to the machine");
      }
      assertNull(m.headers.get("authorization"), "the key never goes to the machine");
    }
  }

  // --- the approvals client --------------------------------------------------------------------

  @Test
  void request_parks_the_call_on_the_org_with_the_key() throws Exception {
    Map<String, Object> ra = section("request_approval");
    try (Stub gw = new Stub()) {
      gw.route("POST", "/v1/sdk/approvals", r -> new Stub.Answer(((Number) ra.get("status")).intValue(), ra.get("body"), null));
      online(gw);
      Approval a = Approvals.request(callOf(obj(ra.get("call")), true));
      assertApproval(a, ra.get("expect"), "request_approval");
      Stub.Req r = gw.paths("/v1/sdk/approvals").get(0);
      assertEquals("Bearer ik_1.s", r.headers.get("authorization"));
      assertEquals("1", r.headers.get("x-sbo-sdk-api-version"));
      assertEquals(obj(ra.get("call")), r.json(), "the call, by its wire names, and nothing else");
    }
  }

  @Test
  void request_defaults_the_service_to_admits() throws Exception {
    try (Stub gw = new Stub()) {
      online(gw);
      gw.reply(ALLOW);
      Superbased.admit("hi");
      String service = (String) gw.paths("/v1/sdk/admit").get(0).json().get("service");
      assertNotNull(service);
      assertFalse(service.isEmpty());
      gw.reply(Map.of("id", "apr_3", "status", "pending"), 202, null);
      Approvals.request(ApprovalCall.builder().tool("refund").traceId("0af7651916cd43dd8448eb211c80319c").build());
      assertEquals(Map.of("tool", "refund", "service", service, "trace_id", "0af7651916cd43dd8448eb211c80319c"), gw.paths("/v1/sdk/approvals").get(0).json());
    }
  }

  @Test
  void tool_and_id_are_checked_before_any_call() throws Exception {
    try (Stub gw = new Stub()) {
      online(gw);
      assertThrows(IllegalArgumentException.class, () -> Approvals.request(ApprovalCall.builder().tool(" ").build()));
      assertThrows(IllegalArgumentException.class, () -> Approvals.request(null));
      assertThrows(IllegalArgumentException.class, () -> Approvals.get(""));
      assertThrows(IllegalArgumentException.class, () -> Approvals.consume("", ApprovalCall.of("x", null)));
      assertTrue(gw.requests.isEmpty());
    }
  }

  @Test
  void poll_every_approval_view() throws Exception {
    try (Stub gw = new Stub()) {
      online(gw);
      for (Map<String, Object> p : rows("poll")) {
        gw.route("GET", "/v1/sdk/approvals/apr_1", r -> new Stub.Answer(((Number) p.get("status")).intValue(), p.get("body"), null));
        assertApproval(Approvals.get("apr_1"), p.get("expect"), (String) p.get("name"));
      }
      assertEquals("Bearer ik_1.s", gw.paths("/v1/sdk/approvals/apr_1").get(0).headers.get("authorization"));
    }
  }

  /** Answer each GET of apr_1 with the next named poll row (the last one repeats). */
  private void scriptPolls(Stub gw, List<String> names) {
    Map<String, Map<String, Object>> polls = new LinkedHashMap<>();
    for (Map<String, Object> p : rows("poll")) {
      polls.put((String) p.get("name"), p);
    }
    AtomicInteger i = new AtomicInteger();
    gw.route(
        "GET",
        "/v1/sdk/approvals/apr_1",
        r -> {
          String name = names.get(Math.min(i.getAndIncrement(), names.size() - 1));
          if ("not_found".equals(name)) {
            return new Stub.Answer(404, Map.of("error", "not_found", "message", "no such approval", "api_version", "v1"), null);
          }
          if ("error".equals(name)) {
            return new Stub.Answer(500, Map.of("error", "internal", "message", "boom", "api_version", "v1"), null);
          }
          Map<String, Object> p = polls.get(name);
          return new Stub.Answer(((Number) p.get("status")).intValue(), p.get("body"), null);
        });
  }

  /** Replace the sleeper with one that records what it was asked and waits only a few ms of it. */
  private static List<Duration> recordSleeps() {
    List<Duration> log = Collections.synchronizedList(new ArrayList<>());
    Approvals.sleeper =
        d -> {
          log.add(d);
          Thread.sleep(Math.min(d.toMillis(), 5));
        };
    return log;
  }

  @Test
  void wait_rows() throws Exception {
    for (Map<String, Object> w : rows("wait")) {
      try (Stub gw = new Stub()) {
        online(gw);
        scriptPolls(gw, (List<String>) w.get("polls"));
        List<Duration> slept = recordSleeps();
        Duration timeout = Duration.ofMillis(((Number) w.get("timeout_ms")).longValue());
        assertEquals(w.get("expect"), Approvals.waitFor("apr_1", timeout), (String) w.get("name"));
        for (Duration d : slept) {
          assertTrue(!d.isNegative() && !d.isZero() && d.compareTo(Approvals.DEFAULT_POLL) <= 0 && d.compareTo(timeout) <= 0, w.get("name") + ": slept " + d);
          if (timeout.compareTo(Approvals.DEFAULT_POLL) >= 0) {
            assertEquals(Duration.ofSeconds(5), d, w.get("name") + ": retry_after_ms honoured");
          }
        }
      }
    }
  }

  @Test
  void wait_honours_retry_after_and_never_throws() throws Exception {
    try (Stub gw = new Stub()) {
      online(gw);
      List<Object> answers =
          Collections.synchronizedList(
              new ArrayList<>(
                  List.<Object>of(
                      Map.of("id", "apr_1", "status", "pending", "retry_after_ms", 1234),
                      Map.of("id", "apr_1", "status", "pending"),
                      Map.of("id", "apr_1", "status", "approved"))));
      gw.route("GET", "/v1/sdk/approvals/apr_1", r -> new Stub.Answer(200, answers.remove(0), null));
      List<Duration> slept = recordSleeps();
      assertEquals("approved", Approvals.waitFor("apr_1", Duration.ofMinutes(1)));
      assertEquals(List.of(Duration.ofMillis(1234), Duration.ofSeconds(5)), slept);
      assertEquals(Approvals.ERROR, Approvals.waitFor("", Duration.ofMillis(1)));
      gw.route("GET", "/v1/sdk/approvals/apr_1", r -> new Stub.Answer(200, rows("poll").get(0).get("body"), null));
      Approvals.sleeper =
          d -> {
            throw new InterruptedException("x");
          };
      assertEquals(Approvals.ERROR, Approvals.waitFor("apr_1", Duration.ofMinutes(1)));
      assertTrue(Thread.interrupted(), "the interrupt is kept");
      Approvals.sleeper =
          d -> {
            throw new IllegalStateException("x");
          };
      assertEquals(Approvals.ERROR, Approvals.waitFor("apr_1", Duration.ofMinutes(1)));
    }
  }

  @Test
  void consume_rows() throws Exception {
    for (Map<String, Object> row : rows("consume")) {
      try (Stub gw = new Stub()) {
        online(gw);
        gw.route("POST", "/v1/sdk/approvals/apr_1/consume", r -> new Stub.Answer(((Number) row.get("status")).intValue(), row.get("body"), headers(row.get("headers"))));
        Verdict v = Approvals.consume("apr_1", callOf(obj(section("request_approval").get("call")), false));
        assertVerdict(v, row.get("expect"), (String) row.get("name"));
        assertEquals(((Number) row.get("status")).intValue(), v.httpStatus(), (String) row.get("name"));
        Stub.Req r = gw.paths("/v1/sdk/approvals/apr_1/consume").get(0);
        assertEquals("Bearer ik_1.s", r.headers.get("authorization"));
        assertEquals(
            Map.of("tool", "refund", "args", Map.of("order", "o-1", "amount", 10L), "service", "checkout", "run_id", "run-1"), r.json(), (String) row.get("name"));
      }
    }
  }

  @Test
  void consume_a_message_only_admit_approval_presents_the_text() throws Exception {
    try (Stub gw = new Stub()) {
      online(gw);
      gw.reply(Map.of("allowed", true, "decision", "allow", "approval_id", "apr_1", "approval_status", "consumed"));
      Verdict v = Approvals.consume("apr_1", ApprovalCall.builder().text("please refund order o-1").service("checkout").build());
      assertTrue(v.allowed());
      assertEquals(Map.of("service", "checkout", "text", "please refund order o-1"), gw.paths("/v1/sdk/approvals/apr_1/consume").get(0).json());
    }
  }

  @Test
  void errors_throw_like_the_other_control_calls() throws Exception {
    try (Stub gw = new Stub()) {
      online(gw);
      gw.reply(Map.of("error", "not_found", "message", "app approvals are off for this organization", "api_version", "v1"), 404, null);
      List<Runnable> calls = List.of(() -> Approvals.request(ApprovalCall.of("refund", null)), () -> Approvals.get("apr_x"), () -> Approvals.consume("apr_x", ApprovalCall.of("refund", null)));
      for (Runnable call : calls) {
        Approvals.ApprovalException e = assertThrows(Approvals.ApprovalException.class, call::run);
        assertEquals(404, e.status());
        assertEquals("not_found", e.code());
      }
      gw.reply(Map.of("error", "bad_request", "message", "args has a duplicate member", "api_version", "v1"), 400, null);
      Approvals.ApprovalException bad = assertThrows(Approvals.ApprovalException.class, () -> Approvals.request(ApprovalCall.of("refund", null)));
      assertEquals(400, bad.status());
      assertEquals("bad_request", bad.code());
      gw.reply(Map.of("error", "conflict", "message", "x"), 409, null);
      assertEquals(409, assertThrows(Approvals.ApprovalException.class, () -> Approvals.consume("apr_1", ApprovalCall.of("refund", null))).status());
      gw.reply("not json".getBytes(java.nio.charset.StandardCharsets.UTF_8), 200, null);
      assertEquals("bad_response", assertThrows(Approvals.ApprovalException.class, () -> Approvals.get("apr_1")).code());
    }
  }

  @Test
  void the_key_rides_only_to_the_org() throws Exception {
    try (Stub machine = new Stub()) {
      Superbased.init(InitOptions.builder().destination("local").nodeUrl(machine.url).apiKey("ik_1.s").exporter(InMemorySpanExporter.create()).build());
      List<Runnable> calls = List.of(() -> Approvals.request(ApprovalCall.of("refund", null)), () -> Approvals.get("apr_1"), () -> Approvals.consume("apr_1", ApprovalCall.of("refund", null)));
      for (Runnable call : calls) {
        assertEquals("no_target", assertThrows(Approvals.ApprovalException.class, call::run).code());
      }
      assertEquals(Approvals.ERROR, Approvals.waitFor("apr_1", Duration.ofMillis(1)));
      synchronized (machine.requests) {
        for (Stub.Req r : machine.requests) {
          assertFalse(r.path.contains("approvals"), "the machine got " + r.path);
        }
      }
    }
  }
}
