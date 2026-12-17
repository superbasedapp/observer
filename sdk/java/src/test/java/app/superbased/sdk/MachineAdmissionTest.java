package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import org.junit.jupiter.api.Test;

/**
 * admission-route-cases.json machine_admission: where the edge route sends
 * admit(), and that it calls nothing when no admission check answers on this
 * machine (a node started with --no-dashboard).
 */
@SuppressWarnings("unchecked")
class MachineAdmissionTest extends SdkTestBase {

  private static Map<String, Object> fixture() throws Exception {
    return (Map<String, Object>) loadContract("admission-route-cases.json").get("machine_admission");
  }

  private static String s(Object o) {
    return o == null ? "" : String.valueOf(o);
  }

  private static String fill(String tmpl, String... kv) {
    for (int i = 0; i + 1 < kv.length; i += 2) {
      tmpl = tmpl.replace("{" + kv[i] + "}", kv[i + 1]);
    }
    return tmpl;
  }

  @Test
  void strings_match_the_contract() throws Exception {
    Map<String, Object> f = fixture();
    assertEquals(s(f.get("path")), Destination.ADMISSION_PATH);
    assertEquals(s(f.get("degraded")), Admit.UNAVAILABLE);
    assertEquals(
        List.of(Destination.DISCOVERY_NOT_ASKED, Destination.DISCOVERY_REFUSED, Destination.DISCOVERY_FAILED, Destination.DISCOVERY_ANSWERED),
        f.get("outcomes"));
    assertEquals(s(f.get("refused_why")), Destination.MACHINE_REFUSED_WHY);
    assertEquals(s(f.get("unavailable_why")), Destination.MACHINE_UNAVAILABLE_WHY);
    assertEquals(s(f.get("reason")), Destination.MACHINE_REASON);
    assertEquals(s(f.get("init_warning")), Destination.MACHINE_INIT_WARNING);
    assertEquals(s(f.get("fix")), Destination.MACHINE_ADMISSION_FIX);
    for (Object eo : (List<Object>) f.get("examples")) {
      Map<String, Object> e = (Map<String, Object>) eo;
      assertEquals(s(e.get("reason")), fill(Destination.MACHINE_REASON, "why", s(e.get("why"))));
      assertEquals(
          s(e.get("init_warning")), fill(Destination.MACHINE_INIT_WARNING, "route", s(e.get("route")), "why", s(e.get("why"))));
    }
    assertEquals(Destination.MACHINE_ADMISSION_FIX, Admit.degradedFix(Admit.UNAVAILABLE, 0, ""));
    assertEquals(((Number) f.get("recheck_seconds")).intValue(), Destination.MACHINE_RECHECK_SECONDS);
    assertEquals(s(f.get("recovered")), Destination.MACHINE_RECOVERED);
  }

  @Test
  void cases() throws Exception {
    List<Object> cs = (List<Object>) fixture().get("cases");
    assertFalse(cs.isEmpty());
    for (Object co : cs) {
      Map<String, Object> c = (Map<String, Object>) co;
      Map<String, Object> e = (Map<String, Object>) c.get("expect");
      String[] got = Destination.machineAdmission(s(c.get("node_url")), s(c.get("outcome")), (Map<String, Object>) c.get("local"));
      assertEquals(s(e.get("url")), got[0], s(c.get("id")));
      assertEquals(s(e.get("why")), got[1], s(c.get("id")));
    }
  }

  @Test
  void init_cases() throws Exception {
    Map<String, Object> f = fixture();
    for (Object co : (List<Object>) f.get("init_cases")) {
      Map<String, Object> c = (Map<String, Object>) co;
      Map<String, Object> e = (Map<String, Object>) c.get("expect");
      String id = s(c.get("id"));
      Superbased.resetForTests();
      logs.clear();
      Env.set("SUPERBASED_DISCOVER", "1");
      String node = Stub.deadUrl();
      Superbased.init(
          InitOptions.builder().exporter(InMemorySpanExporter.create()).destination(s(c.get("destination"))).nodeUrl(node).build());
      String why = fill(s(f.get(s(e.get("why")))), "node_url", node);
      String line = fill(s(f.get("init_warning")), "route", s(e.get("route")), "why", why);
      assertEquals(Boolean.TRUE.equals(e.get("warned")) ? 1 : 0, logs.stream().filter(line::equals).count(), id + ": " + logs);
      boolean failClosed = Boolean.TRUE.equals(c.get("fail_closed"));
      for (int i = 0; i < 2; i++) {
        Verdict v = Superbased.admit("hi", AdmitOptions.builder().failClosed(failClosed).build());
        assertEquals(e.get("allowed"), v.allowed, id);
        assertEquals(s(e.get("degraded")), v.degraded, id);
        assertEquals(((Number) e.get("http_status")).intValue(), v.httpStatus, id);
        assertEquals(fill(s(f.get("reason")), "why", why), v.reason, id);
        assertEquals(v.reason, v.error, id);
      }
      assertEquals(1, logs.stream().filter(line::equals).count(), id);
      assertTrue(logs.stream().noneMatch(l -> l.contains("ConnectException")), id + ": " + logs);
      assertEquals(2L, ((Number) Superbased.diagnostics().get("admission_degraded")).longValue(), id);
    }
  }

  /** A machine that comes up after init is found by a background re-ask, and admit() then asks it. */
  @Test
  void recheck_case() throws Exception {
    Map<String, Object> f = fixture();
    Map<String, Object> c = (Map<String, Object>) f.get("recheck_case");
    Map<String, Object> e = (Map<String, Object>) c.get("expect");
    Env.set("SUPERBASED_DISCOVER", "1");
    String node = Stub.deadUrl();
    Superbased.init(
        InitOptions.builder().exporter(InMemorySpanExporter.create()).destination(s(c.get("destination"))).nodeUrl(node).build());
    List<String> info = Collections.synchronizedList(new ArrayList<>());
    Handler h =
        new Handler() {
          @Override
          public void publish(LogRecord r) {
            info.add(r.getMessage());
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    Util.LOG.addHandler(h);
    long old = Destination.machineRecheckMillis;
    String path = s(f.get("path"));
    // The machine comes up at the node URL.
    try (Stub machine = new Stub(URI.create(node).getPort())) {
      machine.route("GET", Destination.DISCOVERY_PATH, Map.of("api_version", 1, "destination", "local", "local", Map.of("admission_url", node + path)));
      machine.route("POST", path, c.get("machine_answer"));
      Destination.machineRecheckMillis = 0;
      boolean failClosed = Boolean.TRUE.equals(c.get("fail_closed"));
      Map<String, Object> down = (Map<String, Object>) e.get("while_down");
      Verdict v = Superbased.admit("hi", AdmitOptions.builder().failClosed(failClosed).build());
      assertEquals(down.get("allowed"), v.allowed);
      assertEquals(s(down.get("degraded")), v.degraded);
      long deadline = System.nanoTime() + 5_000_000_000L;
      while (Admit.machineAdmission()[0].isEmpty()) {
        assertTrue(System.nanoTime() < deadline, "the re-ask never found the machine");
        Thread.sleep(10);
      }
      Map<String, Object> after = (Map<String, Object>) e.get("after");
      v = Superbased.admit("hi", AdmitOptions.builder().failClosed(failClosed).build());
      assertEquals(after.get("allowed"), v.allowed);
      assertEquals(s(after.get("degraded")), v.degraded);
      assertEquals(1, machine.paths(path).size());
      String line = fill(s(f.get("recovered")), "url", node + path);
      assertEquals(1, info.stream().filter(line::equals).count(), String.valueOf(info));
    } finally {
      Destination.machineRecheckMillis = old;
      Util.LOG.removeHandler(h);
    }
  }
}
