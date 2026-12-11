package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * sdk/contract/sandbox-cases.json (cases, node_checks, client_errors)
 * through Sandbox against a fake node.
 */
@SuppressWarnings("unchecked")
class SandboxTest extends SdkTestBase {

  private static Map<String, Object> contract() throws Exception {
    assumeTrue(Files.exists(contractDir().resolve("sandbox-cases.json")), "sdk/contract is not present");
    return loadContract("sandbox-cases.json");
  }

  private static String s(Map<String, Object> m, String k) {
    Object v = m.get(k);
    return v instanceof String ? (String) v : null;
  }

  private static Sandbox.CreateOptions createOpts(Map<String, Object> a, Sandbox.CreateOptions o) {
    if (s(a, "profile") != null) {
      o.profile(s(a, "profile"));
    }
    if (s(a, "minIsolation") != null) {
      o.minIsolation(s(a, "minIsolation"));
    }
    if (s(a, "network") != null) {
      o.network(s(a, "network"));
    }
    if (a.get("ttl") instanceof Number) {
      o.ttlSeconds(((Number) a.get("ttl")).intValue());
    }
    if (s(a, "runId") != null) {
      o.runId(s(a, "runId"));
    }
    return o;
  }

  private static Sandbox.Limits limits(Object v) {
    if (!(v instanceof Map)) {
      return null;
    }
    Map<String, Object> m = (Map<String, Object>) v;
    Sandbox.Limits l = new Sandbox.Limits();
    if (m.get("wall_ms") instanceof Number) {
      l.wallMs(((Number) m.get("wall_ms")).longValue());
    }
    if (m.get("output_bytes") instanceof Number) {
      l.outputBytes(((Number) m.get("output_bytes")).longValue());
    }
    return l;
  }

  private static List<Sandbox.File> files(Object v) {
    List<Sandbox.File> out = new ArrayList<>();
    if (v instanceof List) {
      for (Object o : (List<Object>) v) {
        Map<String, Object> f = (Map<String, Object>) o;
        out.add(
            f.containsKey("bytes_b64")
                ? Sandbox.File.bytes(s(f, "path"), Base64.getDecoder().decode(s(f, "bytes_b64")))
                : Sandbox.File.text(s(f, "path"), s(f, "content")));
      }
    }
    return out;
  }

  private static Sandbox.Command cmd(Map<String, Object> a) {
    if (a.get("argv") instanceof List) {
      return Sandbox.Command.argv((List<String>) a.get("argv"));
    }
    return Sandbox.Command.code(s(a, "code"), s(a, "runtime"));
  }

  private static Map<String, Object> runWire(Sandbox.RunResult r) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("exit_code", r.exitCode());
    m.put("outcome", r.outcome());
    m.put("stdout", r.stdout());
    m.put("stderr", r.stderr());
    m.put("stdout_truncated", r.stdoutTruncated());
    m.put("stderr_truncated", r.stderrTruncated());
    m.put("granted", r.granted());
    m.put("used", r.used());
    m.put("exec_id", r.execId());
    m.put("detail", r.detail());
    return m;
  }

  private static Map<String, Object> boxWire(Sandbox.BoxInfo b) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("id", b.id());
    m.put("profile", b.profile());
    m.put("isolation", b.isolation());
    m.put("network", b.network());
    m.put("expires_at", b.expiresAt());
    m.put("max_expires_at", b.maxExpiresAt());
    m.put("run_id", b.runId());
    m.put("backend", b.backend());
    return m;
  }

  private static Map<String, Object> statusWire(Sandbox.AppStatus st) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("app_id", st.appId());
    m.put("status", st.status());
    m.put("backend", st.backend());
    m.put(
        "quota",
        Map.of(
            "boxes_at_once", st.quota().boxesAtOnce(),
            "runs_per_minute", st.quota().runsPerMinute(),
            "box_minutes_per_day", st.quota().boxMinutesPerDay()));
    return m;
  }

  /** Runs one case's call: {result | error, events}. */
  private static Map<String, Object> perform(Sandbox sb, Map<String, Object> call) {
    Map<String, Object> a = (Map<String, Object>) call.getOrDefault("args", Map.of());
    Map<String, Object> o = (Map<String, Object>) call.getOrDefault("options", Map.of());
    Map<String, Object> out = new LinkedHashMap<>();
    try {
      String box = s(call, "box");
      switch (s(call, "op")) {
        case "status" -> out.put("result", statusWire(sb.status()));
        case "create" -> out.put("result", boxWire(sb.create(createOpts(a, new Sandbox.CreateOptions())).info()));
        case "extend" -> {
          Sandbox.Box b = sb.box(box);
          Sandbox.BoxInfo info = a.get("ttl") instanceof Number ? b.extend(((Number) a.get("ttl")).intValue()) : b.extend();
          assertEquals(info, b.info(), "extend updates the handle");
          out.put("result", boxWire(info));
        }
        case "writeFiles" -> out.put("result", Map.of("written", sb.box(box).writeFiles(files(a.get("files")))));
        case "readFile" -> {
          int max = a.get("max") instanceof Number ? ((Number) a.get("max")).intValue() : 0;
          Sandbox.FileContent f = sb.box(box).readFile(s(a, "path"), max);
          out.put("result", Map.of("content_b64", Base64.getEncoder().encodeToString(f.bytes()), "size", f.size()));
        }
        case "run" -> {
          Sandbox.RunOptions ro = new Sandbox.RunOptions().limits(limits(o.get("limits"))).env((Map<String, String>) o.get("env"));
          if (Boolean.TRUE.equals(o.get("stream"))) {
            List<Object> evs = new ArrayList<>();
            out.put("events", evs);
            Sandbox.RunResult r = sb.box(box).runStream(cmd(a), ro, ev -> evs.add(Map.of("type", ev.type(), "data", ev.data())));
            out.put("result", runWire(r));
          } else {
            out.put("result", runWire(sb.box(box).run(cmd(a), ro)));
          }
        }
        case "stop" -> out.put("result", Map.of("deleted", sb.box(box).stop()));
        case "runCode" -> {
          Sandbox.RunCodeOptions rc =
              new Sandbox.RunCodeOptions().runtime(s(a, "runtime")).limits(limits(a.get("limits"))).env((Map<String, String>) a.get("env"));
          if (a.get("files") != null) {
            rc.files(files(a.get("files")));
          }
          createOpts(a, rc.box());
          out.put("result", runWire(sb.runCode(s(a, "code"), rc)));
        }
        default -> throw new AssertionError("unknown op " + s(call, "op"));
      }
    } catch (Sandbox.SandboxException e) {
      Map<String, Object> err = new LinkedHashMap<>();
      err.put("code", e.code());
      err.put("status", e.status());
      err.put("message", e.getMessage());
      out.put("error", err);
      out.put("exception", e);
    }
    return out;
  }

  private static void answer(Stub stub, Map<String, Object> c) {
    Map<String, Object> req = (Map<String, Object>) c.get("request");
    Map<String, Object> resp = (Map<String, Object>) c.get("response");
    int status = ((Number) resp.get("status")).intValue();
    Object body;
    String type = "application/json";
    if (resp.get("ndjson") instanceof List) {
      StringBuilder sb = new StringBuilder();
      for (Object l : (List<Object>) resp.get("ndjson")) {
        sb.append(Json.write(l)).append('\n');
      }
      body = sb.toString().getBytes(StandardCharsets.UTF_8);
      type = "application/x-ndjson";
    } else if (resp.get("body") instanceof String) {
      body = ((String) resp.get("body")).getBytes(StandardCharsets.UTF_8);
      type = "text/plain";
    } else {
      body = resp.get("body");
    }
    Stub.Answer ans = new Stub.Answer(status, body, Map.of("Content-Type", type));
    stub.route(s(req, "method"), s(req, "path"), r -> ans);
  }

  private static Map<String, String> query(String q) {
    Map<String, String> m = new LinkedHashMap<>();
    for (String kv : q.split("&")) {
      if (kv.isEmpty()) {
        continue;
      }
      int i = kv.indexOf('=');
      m.put(URLDecoder.decode(kv.substring(0, i), StandardCharsets.UTF_8), URLDecoder.decode(kv.substring(i + 1), StandardCharsets.UTF_8));
    }
    return m;
  }

  /** The token never shows in an exception's message or printed form. */
  private static void noToken(Object e, String token) {
    if (e instanceof Throwable t && token != null && !token.isEmpty()) {
      assertFalse(String.valueOf(t.getMessage()).contains(token), "token in message: " + t.getMessage());
      assertFalse(t.toString().contains(token), "token in toString");
    }
  }

  @Test
  void contractHeader() throws Exception {
    Map<String, Object> C = contract();
    Map<String, Object> auth = (Map<String, Object>) C.get("auth");
    assertEquals("Authorization", auth.get("header"));
    assertEquals("Bearer", auth.get("local_scheme"));
    assertEquals(Sandbox.APP_TOKEN_ENV, auth.get("token_env"));
    assertEquals(Sandbox.NODE_ENV, auth.get("node_env"));
    assertEquals(Sandbox.DEFAULT_NODE, auth.get("default_node"));
    assertEquals(Sandbox.SCOPE, auth.get("scope"));
    assertEquals(Sandbox.PREFIX, ((Map<String, Object>) C.get("prefixes")).get("local"));
  }

  @Test
  void contractCases() throws Exception {
    Map<String, Object> C = contract();
    String token = s(C, "token");
    List<Object> cases = (List<Object>) C.get("cases");
    assertFalse(cases.isEmpty());
    for (Object o : cases) {
      Map<String, Object> c = (Map<String, Object>) o;
      String name = s(c, "name");
      try (Stub stub = new Stub()) {
        answer(stub, c);
        Map<String, Object> got = perform(Sandbox.local(stub.url, token), (Map<String, Object>) c.get("call"));
        noToken(got.get("exception"), token);
        assertEquals(1, stub.requests.size(), name + ": one request");
        Stub.Req r = stub.requests.get(0);
        Map<String, Object> want = (Map<String, Object>) c.get("request");
        assertEquals(s(want, "method"), r.method, name);
        assertEquals(s(want, "path"), r.bare(), name);
        Object wq = want.get("query");
        assertEquals(wq == null ? Map.of() : wq, query(r.query()), name + ": query");
        assertFalse(r.path.contains(token), name + ": token in the URL");
        if (want.containsKey("body")) {
          assertEquals(Json.canonical(want.get("body")), Json.canonical(r.body), name + ": body");
        } else {
          assertEquals(0, r.raw.length, name + ": no body");
        }
        assertFalse(new String(r.raw, StandardCharsets.UTF_8).contains(token), name + ": token in the body");
        assertEquals("Bearer " + token, r.headers.get("authorization"), name);
        for (Map.Entry<String, String> h : r.headers.entrySet()) {
          if (!h.getKey().equals("authorization")) {
            assertFalse(h.getValue().contains(token), name + ": token in header " + h.getKey());
          }
        }
        for (String h : List.of("origin", "referer", "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user")) {
          assertNull(r.headers.get(h), name + ": " + h);
        }
        Map<String, Object> exp = (Map<String, Object>) c.get("expect");
        if (exp.containsKey("error")) {
          Map<String, Object> we = (Map<String, Object>) exp.get("error");
          Map<String, Object> ge = (Map<String, Object>) got.get("error");
          assertNotNull(ge, name + ": want an error, got " + got.get("result"));
          Map<String, Object> g = new LinkedHashMap<>();
          for (String k : we.keySet()) {
            g.put(k, ge.get(k));
          }
          assertEquals(Json.canonical(we), Json.canonical(g), name);
        } else {
          assertNull(got.get("error"), name + ": " + got.get("error"));
          assertEquals(Json.canonical(exp.get("result")), Json.canonical(got.get("result")), name);
        }
        if (exp.containsKey("events")) {
          assertEquals(Json.canonical(exp.get("events")), Json.canonical(got.get("events")), name);
        }
      }
    }
  }

  @Test
  void nodeChecks() throws Exception {
    Map<String, Object> C = contract();
    String token = s(C, "token");
    for (Object o : (List<Object>) C.get("node_checks")) {
      Map<String, Object> nc = (Map<String, Object>) o;
      String node = s(nc, "node");
      boolean ok = Boolean.TRUE.equals(nc.get("ok"));
      assertEquals(ok, Sandbox.nodeIsLoopback(node), node);
      if (!ok) {
        // Refused before any call: a reachable-looking address would
        // otherwise answer node_unreachable.
        Sandbox.SandboxException e = assertThrows(Sandbox.SandboxException.class, () -> Sandbox.local(node, token).status(), node);
        assertEquals(Sandbox.NODE_NOT_LOOPBACK, e.code(), node);
        assertEquals(0, e.status(), node);
        noToken(e, token);
      }
    }
  }

  @Test
  void loopbackNodesAreAsked() throws Exception {
    try (Stub stub = new Stub()) {
      stub.route("GET", Sandbox.PREFIX + "/status", Map.of("app_id", "a"));
      int port = URI.create(stub.url).getPort();
      for (String node : List.of("http://127.0.0.1:" + port, "http://localhost:" + port + "/")) {
        assertEquals("a", Sandbox.local(node, "sbat1_x").status().appId(), node);
      }
      assertEquals(2, stub.requests.size());
    }
  }

  @Test
  void clientErrors() throws Exception {
    Map<String, Object> C = contract();
    for (Object o : (List<Object>) C.get("client_errors")) {
      Map<String, Object> ce = (Map<String, Object>) o;
      String name = s(ce, "name");
      Map<String, Object> want = (Map<String, Object>) ((Map<String, Object>) ce.get("expect")).get("error");
      List<String> nodes = new ArrayList<>(List.of(s(ce, "node")));
      if (name.equals("unreachable")) {
        nodes.add(Stub.deadUrl()); // a closed port on 127.0.0.1
      }
      for (String node : nodes) {
        Sandbox.SandboxException e =
            assertThrows(Sandbox.SandboxException.class, () -> Sandbox.local(node, s(ce, "token")).create(), name + " " + node);
        assertEquals(want.get("code"), e.code(), name);
        assertEquals(((Number) want.get("status")).intValue(), e.status(), name);
        noToken(e, s(ce, "token"));
        if (e.code().equals(Sandbox.NODE_UNREACHABLE)) {
          String host = URI.create(node).getAuthority();
          assertTrue(e.getMessage().contains(host) && e.getMessage().contains("observer start"), e.getMessage());
        }
      }
    }
  }

  @Test
  void noTokenSendsNothingAndEnvIsRead() throws Exception {
    try (Stub stub = new Stub()) {
      stub.route("POST", Sandbox.PREFIX + "/boxes", r -> new Stub.Answer(201, Map.of("box", Map.of("id", "sbx-env")), null));
      Env.set(Sandbox.NODE_ENV, stub.url);
      Sandbox.SandboxException e = assertThrows(Sandbox.SandboxException.class, () -> Sandbox.local().create());
      assertEquals(Sandbox.NO_APP_TOKEN, e.code());
      assertEquals(0, e.status());
      assertEquals(0, stub.requests.size());
      Env.set(Sandbox.APP_TOKEN_ENV, "sbat1_env");
      assertEquals("sbx-env", Sandbox.local().create().id());
      assertEquals("Bearer sbat1_env", stub.requests.get(0).headers.get("authorization"));
      assertEquals("sbx-env", Sandbox.local(null, "sbat1_opt").create().id());
      assertEquals("Bearer sbat1_opt", stub.requests.get(1).headers.get("authorization"));
      Env.set(Sandbox.NODE_ENV, "http://10.0.0.1:8081");
      assertEquals(Sandbox.NODE_NOT_LOOPBACK, assertThrows(Sandbox.SandboxException.class, () -> Sandbox.local().create()).code());
      assertEquals(2, stub.requests.size());
    }
  }

  @Test
  void neverFollowsARedirect() throws Exception {
    try (Stub away = new Stub();
        Stub stub = new Stub()) {
      stub.reply(new byte[0], 302, Map.of("Location", away.url + "/elsewhere"));
      Sandbox.SandboxException e = assertThrows(Sandbox.SandboxException.class, () -> Sandbox.local(stub.url, "sbat1_secret").status());
      assertEquals("http_302", e.code());
      assertEquals(302, e.status());
      assertEquals(0, away.requests.size());
    }
  }

  @Test
  void tokenNeverPrinted() throws Exception {
    String tok = "sbat1_printTOKENprint";
    Sandbox sb = Sandbox.local("http://127.0.0.1:8081", tok);
    assertFalse(sb.toString().contains(tok));
    assertFalse(new Sandbox.Options().appToken(tok).toString().contains(tok));
    assertFalse(sb.box("sbx-1").toString().contains(tok));
    try (Stub stub = new Stub()) {
      stub.route(
          "GET",
          Sandbox.PREFIX + "/status",
          r -> new Stub.Answer(401, Map.of("error", "bad_token", "message", "token " + r.headers.get("authorization") + " is unknown"), null));
      stub.reply(("oops " + tok).getBytes(StandardCharsets.UTF_8), 500, null);
      Sandbox cl = Sandbox.local(stub.url, tok);
      noToken(assertThrows(Sandbox.SandboxException.class, cl::status), tok);
      noToken(assertThrows(Sandbox.SandboxException.class, () -> cl.box("x").stop()), tok);
    }
    noToken(assertThrows(Sandbox.SandboxException.class, () -> Sandbox.local("http://example.com/" + tok, tok).status()), tok);
  }

  @Test
  void streamWithoutExitIsAnError() throws Exception {
    try (Stub stub = new Stub()) {
      stub.reply("{\"type\":\"stdout\",\"data\":\"a\\n\"}\n".getBytes(StandardCharsets.UTF_8), 200, null);
      Sandbox.SandboxException e =
          assertThrows(
              Sandbox.SandboxException.class,
              () -> Sandbox.local(stub.url, "sbat1_x").box("b").runStream(Sandbox.Command.argv("ls"), null, null));
      assertEquals("stream_ended", e.code());
    }
  }

  @Test
  void boxIsAutoCloseableAndClosesOnce() throws Exception {
    try (Stub stub = new Stub()) {
      stub.route("POST", Sandbox.PREFIX + "/boxes", r -> new Stub.Answer(201, Map.of("box", Map.of("id", "sbx-c")), null));
      stub.route("DELETE", Sandbox.PREFIX + "/boxes/sbx-c", Map.of("deleted", true));
      Sandbox sb = Sandbox.local(stub.url, "sbat1_x");
      Sandbox.Box kept;
      try (Sandbox.Box box = sb.create()) {
        kept = box;
        assertEquals("sbx-c", box.id());
      }
      kept.close();
      assertFalse(kept.stop(), "a stop after close sends nothing");
      long deletes = stub.requests.stream().filter(r -> r.method.equals("DELETE")).count();
      assertEquals(1, deletes, "close deletes once");
    }
  }

  @Test
  void ownTimeoutIsTimeout() throws Exception {
    try (Stub stub = new Stub()) {
      stub.route(
          "GET",
          Sandbox.PREFIX + "/status",
          r -> {
            try {
              Thread.sleep(3000);
            } catch (InterruptedException e) {
              Thread.currentThread().interrupt();
            }
            return new Stub.Answer(200, Map.of("app_id", "a"), null);
          });
      Sandbox sb = Sandbox.local(new Sandbox.Options().nodeUrl(stub.url).appToken("sbat1_x").timeout(java.time.Duration.ofMillis(300)));
      Sandbox.SandboxException e = assertThrows(Sandbox.SandboxException.class, sb::status);
      assertEquals(Sandbox.TIMEOUT, e.code());
      assertEquals(0, e.status());
    }
  }

  @Test
  void timeoutsAboveTheNode() {
    assertEquals(java.time.Duration.ofMinutes(6), Sandbox.CREATE_TIMEOUT);
    assertEquals(java.time.Duration.ofSeconds(660), Sandbox.runTimeout(null));
    assertEquals(java.time.Duration.ofSeconds(70), Sandbox.runTimeout(new Sandbox.Limits().wallMs(10_000)));
  }

  @Test
  void exitCodeIsMinusOneWhenNoneWasRead() {
    assertEquals(-1, Sandbox.RunResult.of(Map.of("outcome", "error"), "", "").exitCode());
    assertEquals(0, Sandbox.RunResult.of(Map.of("exit_code", 0), "", "").exitCode());
  }

  @Test
  void badEnvIsRefusedBeforeAnyCall() throws Exception {
    try (Stub stub = new Stub()) {
      Sandbox.Box b = Sandbox.local(stub.url, "sbat1_x").box("b");
      for (String k : List.of("", "A=B", "A\0")) {
        Sandbox.SandboxException e =
            assertThrows(
                Sandbox.SandboxException.class, () -> b.run(Sandbox.Command.argv("env"), new Sandbox.RunOptions().env(Map.of(k, "v"))), k);
        assertEquals("bad_request", e.code());
      }
      assertEquals(0, stub.requests.size());
    }
  }
}
