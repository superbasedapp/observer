package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import org.junit.jupiter.api.Test;

/**
 * The AI Apps seam fixtures (sdk/contract/verdict-cases.json,
 * admission-route-cases.json, policy-verify-cases.json and
 * fixtures/setup/sdk-credential-file-seam.json) and admit()'s route
 * behaviour (docs/plans/ai-apps-seam-build-contract-2026-12-02.md 2.2-2.7).
 */
@SuppressWarnings("unchecked")
class VerdictCasesTest extends SdkTestBase {

  private static Map<String, Object> m(Object o) {
    return (Map<String, Object>) o;
  }

  private static List<Object> l(Object o) {
    return o == null ? List.of() : (List<Object>) o;
  }

  private static String s(Object o) {
    return o == null ? "" : String.valueOf(o);
  }

  private static List<String> strs(Object o) {
    List<String> out = new ArrayList<>();
    for (Object x : l(o)) {
      out.add(String.valueOf(x));
    }
    return out;
  }

  @Test
  void advertised_tokens_and_capability_rows_match_the_generated_table() throws Exception {
    Map<String, Object> v = loadContract("verdict-cases.json");
    assertEquals(strs(v.get("sdk_capabilities")), Seam.ADVERTISED);
    Map<String, Object> caps = loadContract("admission-sdk-capabilities.json");
    List<Object> rows = l(caps.get("rows"));
    assertEquals(rows.size(), Seam.CAP_ROWS.size());
    for (int i = 0; i < rows.size(); i++) {
      Map<String, Object> r = m(rows.get(i));
      List<String> args = new ArrayList<>(strs(r.get("fields")));
      args.addAll(strs(r.get("types")));
      Seam.CapRow mine = Seam.CAP_ROWS.get(i);
      assertEquals(s(r.get("token")), mine.token, "row " + i);
      assertEquals(s(r.get("when")), mine.when, "row " + i);
      assertEquals(args, mine.args, "row " + i);
    }
    List<String> known = new ArrayList<>(Seam.KNOWN_CRITERION_TYPES);
    Collections.sort(known);
    assertEquals(strs(caps.get("known_criterion_types")), known);
  }

  @Test
  void verdict_cases() throws Exception {
    Map<String, Object> f = loadContract("verdict-cases.json");
    List<Object> cases = l(f.get("cases"));
    assertTrue(cases.size() > 50, "the fixture has its rows");
    for (Object co : cases) {
      Map<String, Object> c = m(co);
      String id = s(c.get("id"));
      Map<String, Object> e = m(c.get("expect"));
      Seam.PolicyPlan p = Seam.planFor(Json.write(c.get("policy")), Seam.ADVERTISED);
      String outcome = p.outcome.equals("local") ? "decided" : p.outcome;
      assertEquals(s(e.get("outcome")), outcome, id);
      assertEquals(strs(e.get("missing_capabilities")), p.missing, id);
      if (outcome.equals("refuse_policy")) {
        assertEquals(s(e.get("reject_code")), p.rejectCode, id);
        continue;
      }
      if (!outcome.equals("decided")) {
        continue;
      }
      Map<String, Object> req = m(c.get("request"));
      Seam.RateBucket bucket = new Seam.RateBucket(() -> 1_800_000_000_000L);
      Map<String, Object> rate = m(p.body.get("rate"));
      Map<String, Object> per = rate == null ? null : m(rate.get("per_instance"));
      long prior = req.get("prior_requests") == null ? 0 : ((Number) req.get("prior_requests")).longValue();
      for (int i = 0; i < prior; i++) {
        bucket.take(((Number) per.get("requests")).longValue(), ((Number) per.get("window_seconds")).longValue());
      }
      Seam.Request r = new Seam.Request();
      r.text = s(req.get("text"));
      r.service = s(req.get("service"));
      r.keyId = s(req.get("key_id"));
      r.model = s(req.get("model"));
      r.models = strs(req.get("models"));
      r.provider = s(req.get("provider"));
      r.tags = strs(req.get("tags"));
      Seam.LocalVerdict got = Seam.evaluate(p.body, r, bucket);
      assertEquals(e.get("allowed"), got.allowed, id);
      assertEquals(s(e.get("decision")), got.decision, id);
      assertEquals(s(e.get("severity")), got.severity, id);
      assertEquals(s(e.get("criterion")), got.criterion, id);
      assertEquals(s(e.get("reason")), got.reason, id);
      assertEquals(s(e.get("degraded")), got.degraded, id);
      assertEquals(s(e.get("mode")), got.mode, id);
      long retry = e.get("retry_after_ms") == null ? 0 : ((Number) e.get("retry_after_ms")).longValue();
      assertEquals(retry, got.retryAfterMs, id);
    }
  }

  @Test
  void allow_model_no_model_has_its_own_reason() throws Exception {
    // E2E-13: naming no model is refused with its own reason (pass the model
    // to admit()), distinct from a model the list does not allow.
    Seam.PolicyPlan p = Seam.planFor("{\"mode\":\"enforce\",\"allow\":{\"models\":[\"gpt-5-nano\"]}}", Seam.ADVERTISED);
    Seam.RateBucket bucket = new Seam.RateBucket(() -> 1_800_000_000_000L);
    Seam.Request none = new Seam.Request();
    none.text = "hi";
    none.model = " ";
    none.models = List.of("");
    Seam.Request off = new Seam.Request();
    off.text = "hi";
    off.model = "gpt-5";
    Seam.Request on = new Seam.Request();
    on.text = "hi";
    on.model = "gpt-5-nano";
    Seam.LocalVerdict vNone = Seam.evaluate(p.body, none, bucket);
    Seam.LocalVerdict vOff = Seam.evaluate(p.body, off, bucket);
    Seam.LocalVerdict vOn = Seam.evaluate(p.body, on, bucket);
    assertEquals("allow.model", vNone.criterion);
    assertEquals("allow.model", vOff.criterion);
    assertFalse(vNone.allowed);
    // The end user's reason names no developer step (the dashboard does).
    assertTrue(vNone.reason.contains("named no model") && !vNone.reason.contains("admit()"), vNone.reason);
    assertEquals("This model is not allowed for this app.", vOff.reason);
    assertTrue(vOn.allowed);
  }

  @Test
  void route_cases_announce_lines_and_span_keys() throws Exception {
    Map<String, Object> f = loadContract("admission-route-cases.json");
    for (Object co : l(f.get("cases"))) {
      Map<String, Object> c = m(co);
      Map<String, Object> a = m(c.get("admission_route"));
      Map<String, Object> e = m(c.get("expect"));
      String id = s(c.get("id"));
      if (Boolean.TRUE.equals(e.get("error"))) {
        Seam.RouteException err =
            assertThrows(
                Seam.RouteException.class,
                () ->
                    Seam.resolveRoute(
                        (String) a.get("argument"), (String) a.get("env"), (String) a.get("sdk_file"), s(c.get("destination")), s(c.get("destination_source"))),
                id);
        assertTrue(err.getMessage().contains("superbased-sdk setup") && err.getMessage().contains(Seam.DOCS_ROUTE), id);
        continue;
      }
      String[] got =
          Seam.resolveRoute(
              (String) a.get("argument"), (String) a.get("env"), (String) a.get("sdk_file"), s(c.get("destination")), s(c.get("destination_source")));
      assertEquals(s(e.get("route")), got[0], id);
      assertEquals(s(e.get("route_source")), got[1], id);
    }
    Map<String, Object> ann = m(f.get("announce"));
    for (Object eo : l(ann.get("examples"))) {
      Map<String, Object> ex = m(eo);
      assertEquals(
          s(ex.get("line")),
          Seam.announceLine(s(ex.get("route")), s(ex.get("route_source")), ((Number) ex.get("version")).longValue()));
    }
    Map<String, Object> st = m(ann.get("stale_example"));
    assertEquals(s(st.get("line")), Seam.staleLine(((Number) st.get("applied")).longValue(), ((Number) st.get("published")).longValue()));
    assertEquals(s(m(f.get("route_none_verdict")).get("reason")), Seam.ROUTE_NONE_REASON);
    assertEquals(strs(f.get("span_attributes")), List.of(Seam.ATTR_ROUTE, Seam.ATTR_ROUTE_SOURCE, Seam.ATTR_POLICY_VERSION));
  }

  private static List<Map<String, Object>> verifyCases() throws Exception {
    List<Map<String, Object>> out = new ArrayList<>();
    for (Object co : l(loadContract("policy-verify-cases.json").get("cases"))) {
      out.add(m(co));
    }
    return out;
  }

  /** What the case's SDK holds from setup. */
  private static Seam.Held held(Map<String, Object> c) {
    return new Seam.Held(s(c.get("pin")), s(c.get("org_id")), s(c.get("service")), s(c.get("environment_id")));
  }

  private static void checkVerifyCases() throws Exception {
    List<String> codes = strs(loadContract("policy-verify-cases.json").get("reject_codes"));
    for (Map<String, Object> c : verifyCases()) {
      String id = s(c.get("id"));
      Map<String, Object> la = m(c.get("last_accepted"));
      Seam.Last last = la == null ? null : new Seam.Last(((Number) la.get("version")).longValue(), s(la.get("digest")));
      Seam.PolicyCheck got = Seam.verifyPolicy(m(c.get("response")), held(c), last, Seam.ADVERTISED);
      Map<String, Object> e = m(c.get("expect"));
      assertEquals(s(e.get("status")), got.status, id);
      assertEquals(s(e.get("reject_code")), got.rejectCode, id);
      assertEquals(strs(e.get("missing_capabilities")), got.missing, id);
      assertEquals(((Number) e.get("version")).longValue(), got.version, id);
      assertEquals(s(e.get("digest")), got.digest, id);
      assertEquals(e.get("judged"), got.judged, id);
      if (!got.rejectCode.isEmpty()) {
        assertTrue(codes.contains(got.rejectCode), id + ": " + got.rejectCode);
      }
      if (got.status.equals("accepted")) {
        assertEquals(s(m(c.get("response")).get("service")), got.service, id);
      }
    }
  }

  @Test
  void policy_verify_cases() throws Exception {
    checkVerifyCases();
  }

  /** Finding L2: Go's Ed25519 semantics in pure Java give every vector's outcome. */
  @Test
  void policy_verify_cases_through_the_go_ed25519_path() throws Exception {
    Seam.forceGoEd25519 = true;
    try {
      checkVerifyCases();
    } finally {
      Seam.forceGoEd25519 = false;
    }
    int edges = 0;
    for (Map<String, Object> c : verifyCases()) {
      if (s(c.get("id")).startsWith("ed25519-")) {
        edges++;
      }
    }
    assertTrue(edges >= 8, edges + " edge cases");
  }

  @Test
  void no_pin_org_or_bound_service_refuses_the_pull_before_verifying() throws Exception {
    Map<String, Object> c = verifyCases().get(0);
    String pin = s(c.get("pin"));
    String org = s(c.get("org_id"));
    for (Seam.Held h :
        List.of(
            new Seam.Held("", org, "checkout", ""),
            new Seam.Held(pin, "", "checkout", ""),
            new Seam.Held(pin, org, "", ""),
            new Seam.Held(pin, org, "  ", ""))) {
      Seam.PolicyCheck got = Seam.verifyPolicy(m(c.get("response")), h, null, Seam.ADVERTISED);
      assertEquals("no_pin", got.status);
      assertEquals("no_pin", got.rejectCode);
    }
  }

  private static Fake initInSdk(Map<String, Object> c, String appService, String boundService, String boundEnv) {
    Superbased.resetForTests();
    Fake fake = new Fake();
    fake.policyBody = c.get("response");
    Http.transport = fake;
    Env.set(Seam.ENV_ORG_ID, s(c.get("org_id")));
    Env.set(Seam.ENV_BOUND_SERVICE, boundService);
    Env.set(Seam.ENV_BOUND_ENVIRONMENT_ID, boundEnv);
    InitOptions.Builder b =
        InitOptions.builder()
            .exporter(InMemorySpanExporter.create())
            .destination("online")
            .orgUrl("https://gw.example")
            .apiKey("k1.s")
            .admissionRoute("in-sdk")
            .policyKeyPin(s(c.get("pin")));
    if (appService != null) {
      b.serviceName(appService);
    }
    Superbased.init(b.build());
    return fake;
  }

  /** Finding M1: an in-SDK check matches applies_to.services against the bound service. */
  @Test
  void admit_probes_use_the_bound_service_not_the_apps_service_name() throws Exception {
    int ran = 0;
    for (Map<String, Object> c : verifyCases()) {
      for (Object po : l(c.get("admit"))) {
        Map<String, Object> probe = m(po);
        Fake fake = initInSdk(c, s(probe.get("app_service")), s(c.get("service")), null);
        Verdict v = Superbased.admit(s(probe.get("text")), AdmitOptions.defaults());
        String id = s(c.get("id")) + " / " + s(probe.get("app_service"));
        assertEquals(0, fake.count("/v1/sdk/admit"), id);
        Map<String, Object> e = m(probe.get("expect"));
        assertEquals(e.get("allowed"), v.allowed, id);
        assertEquals(s(e.get("decision")), v.decision, id);
        assertEquals(s(e.get("severity")), v.severity, id);
        assertEquals(s(e.get("criterion")), v.criterion, id);
        assertEquals(s(e.get("reason")), v.reason, id);
        assertEquals(s(e.get("degraded")), v.degraded, id);
        assertEquals(s(e.get("mode")), v.mode, id);
        ran++;
      }
    }
    assertTrue(ran >= 4, ran + " probes");
  }

  /** SUPERBASED_BOUND_SERVICE names the bound app as a pair with SUPERBASED_BOUND_ENVIRONMENT_ID. */
  @Test
  void the_bound_service_from_the_environment_is_a_pair() throws Exception {
    Map<String, Object> c = null;
    for (Map<String, Object> x : verifyCases()) {
      if (s(x.get("id")).equals("bound-to-other-environment")) {
        c = x;
      }
    }
    assertNotNull(c);
    for (String envId : List.of("env-a", "")) {
      Fake fake = initInSdk(c, null, "Checkout", envId.isEmpty() ? null : envId);
      Verdict v = Superbased.admit("x".repeat(100), AdmitOptions.defaults());
      boolean local = !envId.isEmpty();
      assertEquals(local ? 0 : 1, fake.count("/v1/sdk/admit"), "env " + envId);
      if (local) {
        assertEquals("prefilter.length", v.criterion);
      }
    }
  }

  /** Finding L1c: the accepted version survives a restart; a corrupt floor is no floor. */
  @Test
  void the_policy_floor_survives_a_restart() throws Exception {
    Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
    for (Map<String, Object> c : verifyCases()) {
      byId.put(s(c.get("id")), c);
    }
    Map<String, Object> newer = byId.get("judged-accepted");
    Map<String, Object> older = byId.get("accepted");
    Path dir = Files.createTempDirectory("sbo-floor-");
    String path = PolicyFloor.path(dir.resolve("sub").resolve("sdk-credential").toString());
    java.util.function.Function<Map<String, Object>, Seam.PolicyClient> client =
        c ->
            new Seam.PolicyClient(
                "https://gw.example", "k1.s", held(c), (mm, u, h, b) -> new Seam.Reply(200, Map.of(), Json.write(c.get("response"))), path);
    Seam.PolicyClient first = client.apply(newer);
    assertEquals("accepted", first.refresh());
    assertEquals(9, first.version());
    if (Path.of(path).getFileSystem().supportedFileAttributeViews().contains("posix")) {
      assertEquals(PolicyFloor.ownerOnly(), Files.getPosixFilePermissions(Path.of(path)));
    }
    Seam.PolicyClient restarted = client.apply(older);
    assertEquals("verify_failed", restarted.refresh());
    assertEquals("version_replay", restarted.rejectCode);
    assertEquals(0, restarted.version());
    String key = PolicyFloor.key(s(older.get("org_id")), held(older).subject());
    PolicyFloor.write(path, key, new Seam.Last(7, s(m(older.get("expect")).get("digest"))));
    assertEquals(9, PolicyFloor.read(path, key).version, "a write never lowers a floor");
    Files.writeString(Path.of(path), "{not json");
    Seam.PolicyClient fresh = client.apply(older);
    assertEquals("accepted", fresh.refresh());
    assertEquals(7, fresh.version());
    assertEquals(7, PolicyFloor.read(path, key).version);
    assertNull(PolicyFloor.read(path, PolicyFloor.key(s(older.get("org_id")), Seam.sdkAppSubject("billing", ""))));
    Files.deleteIfExists(Path.of(path));
    Files.deleteIfExists(Path.of(path).getParent());
    Files.deleteIfExists(dir);
  }

  @Test
  void credential_file_seam_lines_read_and_write() throws Exception {
    Map<String, Object> f = loadContract("fixtures/setup/sdk-credential-file-seam.json");
    String text = String.join("\n", strs(f.get("lines"))) + "\n";
    SdkFile.Record r = SdkFile.parse(text.getBytes(StandardCharsets.UTF_8));
    Map<String, Object> e = m(f.get("expect"));
    assertEquals("", r.problem);
    assertEquals(s(e.get("admission_route")), r.admissionRoute);
    assertEquals(s(e.get("policy_key_pin")), r.policyKeyPin);
    assertEquals(s(e.get("org_id")), r.orgId);
    assertEquals(s(e.get("service")), r.service);
    assertEquals(s(e.get("environment_id")), r.environmentId);
    assertEquals(
        strs(f.get("seam_lines")),
        Seam.seamCredentialLines(
            s(e.get("admission_route")), s(e.get("policy_key_pin")), s(e.get("org_id")), s(e.get("service")), s(e.get("environment_id"))));
    assertEquals(s(e.get("policy_key_pin")), Seam.pinFor(s(f.get("org_policy_public_key"))));
    // A malformed pin is dropped with the next step.
    SdkFile.Record bad = SdkFile.parse("k1.s\npolicy_key_pin=zz\n".getBytes(StandardCharsets.UTF_8));
    assertEquals("", bad.policyKeyPin);
    assertTrue(String.join(" ", bad.warnings).contains("superbased-sdk setup"));
  }

  /** A transport that answers by path and records every call. */
  static final class Fake implements Http.Transport {
    final List<Http.Call> calls = Collections.synchronizedList(new ArrayList<>());
    final Map<String, Object> policy = new LinkedHashMap<>();
    Object policyBody;
    String leaseBody = "{\"leases\":[],\"strict_caps\":[],\"refused\":[]}";

    @Override
    public Http.Raw send(Http.Call call) {
      calls.add(call);
      String path = java.net.URI.create(call.url).getPath();
      String body;
      if (path.equals("/v1/sdk/policy")) {
        body = Json.write(policyBody);
      } else if (path.equals("/v1/sdk/lease")) {
        body = leaseBody;
      } else if (path.equals("/v1/sdk/policy/state")) {
        return new Http.Raw(204, Map.of(), new byte[0]);
      } else {
        body = "{\"allowed\": true, \"decision\": \"allow\", \"mode\": \"enforce\"}";
      }
      return new Http.Raw(200, Map.of("etag", "\"pr-x\""), body.getBytes(StandardCharsets.UTF_8));
    }

    long count(String path) {
      synchronized (calls) {
        return calls.stream().filter(c -> java.net.URI.create(c.url).getPath().equals(path)).count();
      }
    }
  }

  @Test
  void admit_with_no_route_makes_no_call() {
    Fake fake = new Fake();
    Http.transport = fake;
    Verdict v = Superbased.admit("hello", AdmitOptions.defaults());
    assertEquals(0, fake.calls.size());
    assertTrue(v.allowed);
    assertEquals(Seam.ROUTE_NOT_CONFIGURED, v.degraded);
    assertEquals(Seam.ROUTE_NONE_REASON, v.reason);
    Verdict closed = Superbased.admit("hello", AdmitOptions.builder().failClosed(true).build());
    assertFalse(closed.allowed);
    assertEquals(0, fake.calls.size());
  }

  /** A check that did not run is easy to notice (review AE-6): one warning for the cause, every call counted. */
  @Test
  void admit_with_no_route_warns_once_and_counts_every_call() {
    Http.transport = new Fake();
    for (int i = 0; i < 3; i++) {
      Superbased.admit("hello", AdmitOptions.defaults());
    }
    List<String> said = new ArrayList<>();
    synchronized (logs) {
      for (String l : logs) {
        if (l.contains("admit()")) {
          said.add(l);
        }
      }
    }
    assertEquals(1, said.size(), said.toString());
    assertTrue(said.get(0).contains(Seam.ROUTE_NOT_CONFIGURED) && said.get(0).contains("no admission route is set"), said.get(0));
    Map<String, Object> d = Superbased.diagnostics();
    assertEquals(3L, d.get("admission_degraded"));
    assertTrue(String.valueOf(d.get("admission_last_error")).contains("no admission route is set"), d.toString());
  }

  @Test
  void init_rejects_an_invalid_route_and_an_unreachable_explicit_one() {
    assertThrows(
        Seam.RouteException.class,
        () -> Superbased.init(InitOptions.builder().exporter(InMemorySpanExporter.create()).admissionRoute("anywhere").build()));
    for (String route : List.of("in-sdk", "org")) {
      Seam.RouteException e =
          assertThrows(
              Seam.RouteException.class,
              () ->
                  Superbased.init(
                      InitOptions.builder().exporter(InMemorySpanExporter.create()).destination("local").admissionRoute(route).build()));
      assertTrue(e.getMessage().contains("superbased-sdk setup") && e.getMessage().contains(Seam.DOCS_ROUTE));
    }
  }

  /** Captures INFO lines too (the base class keeps warnings only). */
  static final class Lines extends Handler implements AutoCloseable {
    final List<String> lines = Collections.synchronizedList(new ArrayList<>());

    Lines() {
      Util.LOG.addHandler(this);
      Util.LOG.setLevel(Level.ALL);
    }

    @Override
    public void publish(LogRecord r) {
      lines.add(r.getMessage());
    }

    @Override
    public void flush() {}

    @Override
    public void close() {
      Util.LOG.removeHandler(this);
      Util.LOG.setLevel(null);
    }
  }

  @Test
  void in_sdk_checks_an_accepted_policy_locally_and_sends_a_judged_one_to_the_org() throws Exception {
    Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
    for (Map<String, Object> c : verifyCases()) {
      byId.put(s(c.get("id")), c);
    }
    for (String id : List.of("accepted", "judged-accepted")) {
      Superbased.resetForTests();
      Map<String, Object> c = byId.get(id);
      Fake fake = new Fake();
      fake.policyBody = c.get("response");
      Http.transport = fake;
      Env.set(Seam.ENV_ORG_ID, s(c.get("org_id")));
      Env.set(Seam.ENV_BOUND_SERVICE, s(c.get("service")));
      try (Lines lines = new Lines()) {
        Superbased.init(
            InitOptions.builder()
                .exporter(InMemorySpanExporter.create())
                .destination("online")
                .orgUrl("https://gw.example")
                .apiKey("k1.s")
                .admissionRoute("in-sdk")
                .policyKeyPin(s(c.get("pin")))
                .build());
        assertTrue(lines.lines.contains(Seam.announceLine("in-sdk", "argument", 0)), String.join("\n", lines.lines));
        Verdict v = Superbased.admit("x".repeat(100), AdmitOptions.defaults());
        boolean local = id.equals("accepted");
        assertEquals(local ? 0 : 1, fake.count("/v1/sdk/admit"), id);
        if (local) {
          assertFalse(v.allowed);
          assertEquals("prefilter.length", v.criterion);
          long version = ((Number) m(c.get("expect")).get("version")).longValue();
          assertTrue(lines.lines.contains(Seam.announceLine("in-sdk", "argument", version)), String.join("\n", lines.lines));
        }
      }
    }
  }

  @Test
  void the_policy_state_report_is_sent_on_a_change_with_the_route() throws Exception {
    Map<String, Object> c = verifyCases().get(0);
    Fake fake = new Fake();
    fake.policyBody = c.get("response");
    Http.transport = fake;
    Env.set(Seam.ENV_ORG_ID, s(c.get("org_id")));
    Env.set(Seam.ENV_BOUND_SERVICE, s(c.get("service")));
    Superbased.init(
        InitOptions.builder()
            .exporter(InMemorySpanExporter.create())
            .destination("online")
            .orgUrl("https://gw.example")
            .apiKey("k1.s")
            .admissionRoute("in-sdk")
            .policyKeyPin(s(c.get("pin")))
            .build());
    Superbased.admit("hi", AdmitOptions.defaults());
    Superbased.admit("hi again", AdmitOptions.defaults());
    long deadline = System.currentTimeMillis() + 5000;
    while (fake.count("/v1/sdk/policy/state") == 0 && System.currentTimeMillis() < deadline) {
      Thread.sleep(10);
    }
    assertEquals(1, fake.count("/v1/sdk/policy/state"), "one report: the second admit changed nothing");
    Http.Call report = null;
    for (Http.Call call : fake.calls) {
      if (call.url.endsWith("/v1/sdk/policy/state")) {
        report = call;
      }
    }
    assertNotNull(report);
    Map<String, Object> body = m(Json.parse(new String(report.body, StandardCharsets.UTF_8)));
    assertEquals("accepted", body.get("status"));
    assertEquals("in-sdk", body.get("route"));
    assertEquals("argument", body.get("route_source"));
    assertEquals("java", body.get("sdk_lang"));
    assertTrue(s(body.get("instance_id")).matches("[0-9a-f]{16}"));
    assertEquals(strs(body.get("capabilities")), Seam.ADVERTISED);
  }

  private static Map<String, Object> leaseAnswer(long spent, String enforcement, long expiresMs, Map<String, Object> extra) {
    Map<String, Object> lease = new LinkedHashMap<>();
    lease.put("lease_id", "L1");
    lease.put("slice_tokens", 100L);
    lease.put("spent_tokens", spent);
    lease.put("expires_at", Instant.ofEpochMilli(expiresMs).toString());
    lease.put("enforcement", enforcement);
    Map<String, Object> a = new LinkedHashMap<>();
    a.put("renew_every_ms", 10000L);
    a.put("skew_ms", 2000L);
    a.put("leases", List.of(lease));
    a.put("strict_caps", List.of());
    a.put("refused", List.of());
    a.putAll(extra);
    return a;
  }

  /**
   * P3, L1a: a credential file with no org_id or no bound service is never pulled unbound; the
   * warning names the next step.
   */
  @Test
  void credential_without_org_id_refuses_with_next_step() {
    assertEquals(Seam.NO_PIN_WARNING, Seam.seamCredentialWarning("", "org-1", "checkout"));
    String w = Seam.seamCredentialWarning("ab".repeat(32), "", "checkout");
    assertEquals(Seam.NO_ORG_ID_WARNING, w);
    assertTrue(w.contains("superbased-sdk setup") && w.contains(Seam.DOCS_POLICY));
    for (String svc : List.of("", "  ")) {
      String ws = Seam.seamCredentialWarning("ab".repeat(32), "org-1", svc);
      assertEquals(Seam.NO_SERVICE_WARNING, ws);
      assertTrue(ws.contains("superbased-sdk setup") && ws.contains(Seam.DOCS_POLICY) && ws.contains(Seam.ENV_BOUND_SERVICE));
    }
    assertEquals("", Seam.seamCredentialWarning("ab".repeat(32), "org-1", "checkout"));
  }

  /** The org has no lease route or cannot answer: every request goes to the org check (contract 2.3). */
  @Test
  void lease_unanswered_goes_to_org_until_confirmed() {
    AtomicLong now = new AtomicLong(1_800_000_000_000L);
    List<Map<String, Object>> sent = new ArrayList<>();
    List<Map<String, Object>> answers = new ArrayList<>();
    Seam.LeaseClient lc =
        new Seam.LeaseClient(
            b -> {
              sent.add(b);
              return answers.isEmpty() ? null : answers.remove(0);
            },
            "0123456789abcdef",
            now::get);
    assertFalse(lc.acquire());
    assertEquals("org", lc.check().where);
    assertEquals(1, sent.size(), "no retry inside the renew interval");
    now.addAndGet(11_000);
    answers.add(Map.of("leases", List.of(), "strict_caps", List.of(), "refused", List.of()));
    assertEquals("local", lc.check().where);
    assertEquals(2, sent.size());
    assertEquals("acquire", sent.get(1).get("op"));
  }

  @Test
  void lease_draw_renew_and_expiry_hard_deny() {
    AtomicLong now = new AtomicLong(1_800_000_000_000L);
    List<Map<String, Object>> sent = new ArrayList<>();
    List<Map<String, Object>> answers = new ArrayList<>(List.of(leaseAnswer(0, "hard", now.get() + 30_000, Map.of())));
    Seam.LeaseClient lc =
        new Seam.LeaseClient(
            b -> {
              sent.add(b);
              return answers.isEmpty() ? null : answers.remove(0);
            },
            "0123456789abcdef",
            now::get);
    assertTrue(lc.acquire());
    assertEquals("local", lc.check().where);
    lc.record(40);
    now.addAndGet(11_000);
    answers.add(leaseAnswer(40, "hard", now.get() + 30_000, Map.of()));
    assertEquals("local", lc.check().where);
    Map<String, Object> renew = sent.get(sent.size() - 1);
    assertEquals("renew", renew.get("op"));
    assertEquals(40L, m(l(renew.get("leases")).get(0)).get("spent_tokens"));
    now.addAndGet(40_000);
    Seam.LeaseDecision d = lc.check();
    assertEquals("deny", d.where);
    assertEquals(Seam.LEASE_EXPIRED_REASON, d.reason);

    Seam.LeaseClient soft = new Seam.LeaseClient(b -> null, "x", now::get);
    soft.apply(leaseAnswer(0, "soft", now.get() - 1000, Map.of()));
    Seam.LeaseDecision sd = soft.check();
    assertEquals("allow", sd.where);
    assertEquals("lease_unconfirmed", sd.degraded);

    Seam.LeaseClient strict = new Seam.LeaseClient(b -> null, "x", now::get);
    strict.apply(leaseAnswer(0, "hard", now.get() + 60_000, Map.of("strict_caps", List.of(Map.of("why", "usd_only")))));
    assertEquals("org", strict.check().where);

    Seam.LeaseClient ex = new Seam.LeaseClient(b -> null, "x", now::get);
    ex.apply(Map.of("leases", List.of(), "strict_caps", List.of(), "refused", List.of(Map.of("code", "cap_exhausted"))));
    Seam.LeaseDecision ed = ex.check();
    assertEquals("deny", ed.where);
    assertTrue(ed.reason.contains("Limits page"));
  }

  @Test
  void a_finished_llm_span_draws_its_tokens_from_the_held_slice() throws Exception {
    Map<String, Object> c = verifyCases().get(0);
    Fake fake = new Fake();
    fake.policyBody = c.get("response");
    fake.leaseBody = Json.write(leaseAnswer(0, "hard", System.currentTimeMillis() + 30_000, Map.of()));
    Http.transport = fake;
    Env.set(Seam.ENV_ORG_ID, s(c.get("org_id")));
    Env.set(Seam.ENV_BOUND_SERVICE, s(c.get("service")));
    InMemorySpanExporter mem = InMemorySpanExporter.create();
    Superbased.init(
        InitOptions.builder()
            .exporter(mem)
            .destination("online")
            .orgUrl("https://gw.example")
            .apiKey("k1.s")
            .admissionRoute("in-sdk")
            .policyKeyPin(s(c.get("pin")))
            .build());
    Superbased.admit("hi", AdmitOptions.defaults());
    io.opentelemetry.api.trace.Span sp = Superbased.tracer().spanBuilder("chat").startSpan();
    Superbased.setUsage(sp, Usage.builder().inputTokens(30L).outputTokens(12L).build());
    sp.end();
    Superbased.shutdown();
    Http.Call release = null;
    for (Http.Call call : fake.calls) {
      if (call.url.endsWith("/v1/sdk/lease") && new String(call.body, StandardCharsets.UTF_8).contains("\"release\"")) {
        release = call;
      }
    }
    assertNotNull(release, "shutdown releases the slice");
    Map<String, Object> body = m(Json.parse(new String(release.body, StandardCharsets.UTF_8)));
    assertEquals(42L, m(l(body.get("leases")).get(0)).get("spent_tokens"));
  }

  @Test
  void refusal_message_names_the_next_step_and_the_link() {
    String msg = Seam.refusalMessage("capability_mismatch", List.of("sdk.admission.pii"));
    assertTrue(msg.contains("sdk.admission.pii") && msg.contains("Upgrade") && msg.contains(Seam.DOCS_POLICY));
    assertTrue(Seam.refusalMessage("unknown_field", List.of()).contains("does not know"));
  }

  @Test
  void ed25519_rejects_a_tampered_signature() {
    byte[] pub = new byte[32];
    assertFalse(Seam.ed25519Verify(pub, new byte[] {1}, new byte[64]));
    assertFalse(Seam.ed25519Verify(Base64.getDecoder().decode("AAAA"), new byte[0], new byte[64]));
  }

  @Test
  void the_stale_warning_is_logged_once_per_published_version() throws Exception {
    Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
    for (Map<String, Object> c : verifyCases()) {
      byId.put(s(c.get("id")), c);
    }
    List<Object> served =
        new ArrayList<>(List.of(byId.get("accepted").get("response"), byId.get("refused-token").get("response"), byId.get("refused-token").get("response")));
    Map<String, Object> acc = byId.get("accepted");
    Seam.PolicyClient pc =
        new Seam.PolicyClient(
            "https://gw.example", "k1.s", held(acc), (m, u, h, b) -> new Seam.Reply(200, Map.of(), Json.write(served.remove(0))), "");
    for (int i = 0; i < 3; i++) {
      pc.refresh();
    }
    assertEquals(7, pc.version());
    assertEquals(1, logs.stream().filter(l -> l.equals(Seam.staleLine(7, 10))).count(), String.join("\n", logs));
  }
}
