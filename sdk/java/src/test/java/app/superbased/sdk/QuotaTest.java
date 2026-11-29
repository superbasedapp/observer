package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The customer governance API client (AI gateway wave 2, lane W2-BUDSCOPE). */
@SuppressWarnings("unchecked")
class QuotaTest extends SdkTestBase {

  private static void online(Stub gw) {
    Superbased.init(InitOptions.builder().destination("online").orgUrl(gw.url).apiKey("ik_1.s").exporter(InMemorySpanExporter.create()).build());
  }

  @Test
  void quota_reads_the_org_with_the_key() throws Exception {
    try (Stub gw = new Stub()) {
      Map<String, Object> body =
          Map.of(
              "subject", Map.of("level", "customer", "id", "cust-9"),
              "windows", List.of(Map.of("window", "monthly", "limits", List.of(Map.of("unit", "usd", "cap", 10, "remaining", 6.75)))));
      gw.route("GET", "/v1/sdk/quota", body);
      online(gw);
      Map<String, Object> q = Quota.get(Quota.Subject.customer("cust-9"));
      Map<String, Object> w = (Map<String, Object>) ((List<Object>) q.get("windows")).get(0);
      assertEquals(6.75, ((Map<String, Object>) ((List<Object>) w.get("limits")).get(0)).get("remaining"));
      Stub.Req r = gw.paths("/v1/sdk/quota").get(0);
      assertEquals("/v1/sdk/quota?customer=cust-9", r.path);
      assertEquals("Bearer ik_1.s", r.headers.get("authorization"));
      assertEquals("1", r.headers.get("x-sbo-sdk-api-version"));
      Quota.get(Quota.Subject.endUser("alice"));
      assertEquals("/v1/sdk/quota?end_user=alice", gw.paths("/v1/sdk/quota").get(1).path);
    }
  }

  @Test
  void subject_and_limit_are_checked() {
    assertThrows(IllegalArgumentException.class, () -> Quota.Subject.customer(" "));
    assertThrows(IllegalArgumentException.class, () -> Quota.get(null));
    assertThrows(IllegalArgumentException.class, () -> Quota.usageLedger(Quota.Subject.customer("c"), "", 501));
  }

  @Test
  void off_switch_errors_and_paging() throws Exception {
    try (Stub gw = new Stub()) {
      online(gw);
      gw.route("GET", "/v1/sdk/quota", r -> new Stub.Answer(404, Map.of("error", "customer_api_disabled"), null));
      assertThrows(Quota.CustomerApiDisabledException.class, () -> Quota.get(Quota.Subject.customer("c")));
      gw.route("GET", "/v1/sdk/quota", r -> new Stub.Answer(500, Map.of("error", "internal"), null));
      assertThrows(Quota.QuotaException.class, () -> Quota.get(Quota.Subject.customer("c")));
      gw.route(
          "GET",
          "/v1/sdk/usage-ledger",
          r ->
              new Stub.Answer(
                  200,
                  r.path.contains("cursor=n1")
                      ? Map.of("entries", List.of(Map.of("request_id", "r1")), "next_cursor", "")
                      : Map.of("entries", List.of(Map.of("request_id", "r2")), "next_cursor", "n1"),
                  null));
      Map<String, Object> page = Quota.usageLedger(Quota.Subject.customer("c"), null, 1);
      assertEquals("n1", page.get("next_cursor"));
      assertEquals("/v1/sdk/usage-ledger?customer=c&limit=1", gw.paths("/v1/sdk/usage-ledger").get(0).path);
      page = Quota.usageLedger(Quota.Subject.customer("c"), (String) page.get("next_cursor"), 1);
      assertEquals("", page.get("next_cursor"));
    }
  }

  @Test
  void needs_the_online_destination() throws Exception {
    try (Stub machine = new Stub()) {
      Superbased.init(InitOptions.builder().destination("local").nodeUrl(machine.url).exporter(InMemorySpanExporter.create()).build());
      assertThrows(Quota.QuotaException.class, () -> Quota.get(Quota.Subject.customer("c")));
      assertTrue(machine.requests.isEmpty());
    }
  }
}
