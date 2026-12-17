package app.superbased.sdk;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.logs.data.LogRecordData;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;

/**
 * Shared set-up for the add-on's tests, in the core's package so they can
 * reach its test seams (the core's own test base is not shipped in a jar):
 * SDK state reset, SUPERBASED_* and OTEL_* unset, discovery off, every
 * request answered by a stub, and the log records and metrics the SDK sends
 * captured. The add-on itself is the real one, loaded by name.
 */
@SuppressWarnings("unchecked")
abstract class ApmTestBase {
  static final String GATEWAY = "https://gw.example.com";

  /** Every request the SDK sends (each answered 200 with an empty JSON object). */
  final List<Http.Call> calls = Collections.synchronizedList(new ArrayList<>());

  /** The log records sent. */
  final List<LogRecordData> sent = Collections.synchronizedList(new ArrayList<>());

  /** The metrics sent. */
  final List<MetricData> metricsSent = Collections.synchronizedList(new ArrayList<>());

  private String noCredentialFile = "";

  @BeforeEach
  void cleanSdk() {
    Superbased.resetForTests();
    Env.resetForTests();
    for (String k : System.getenv().keySet()) {
      if (k.startsWith("SUPERBASED_") || k.startsWith("OTEL_") || k.startsWith("OBSERVER_CAPTURE")) {
        Env.set(k, null);
      }
    }
    Env.set("SUPERBASED_DISCOVER", "0");
    noCredentialFile = Path.of(System.getProperty("java.io.tmpdir"), "superbased-apm-test-" + System.nanoTime()).toString();
    Env.set(SdkFile.ENV_CREDENTIAL_FILE, noCredentialFile);
    ServiceName.project = () -> "";
    Http.transport =
        call -> {
          calls.add(call);
          return new Http.Raw(200, Map.of(), "{}".getBytes(StandardCharsets.UTF_8));
        };
    LogCollector.tap = sent::addAll;
    Collectors.metricsTap = metricsSent::addAll;
    LogCollector.retryBackoffMs = 0;
  }

  @AfterEach
  void cleanAfter() throws IOException {
    Files.deleteIfExists(Path.of(PolicyFloor.path(noCredentialFile)));
    Superbased.resetForTests();
    Env.resetForTests();
    ServiceName.project = ServiceName::mainJarTitle;
    SdkFile.reader = SdkFile.defaultReader();
  }

  /** An online destination with a credential; spans go to memory. */
  static InitOptions.Builder online(InitOptions.Builder b) {
    return b.destination("online").orgUrl(GATEWAY).apiKey("ik_1.s").exporter(InMemorySpanExporter.create());
  }

  static Path contractDir() {
    String p = System.getProperty("superbased.contract.dir");
    if (p == null || p.isEmpty()) {
      p = "../contract";
    }
    return Path.of(p);
  }

  static Map<String, Object> loadContract(String file) {
    try {
      return (Map<String, Object>) Json.parse(Files.readString(contractDir().resolve(file), StandardCharsets.UTF_8));
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  static Map<String, Object> section(String name) {
    return (Map<String, Object>) loadContract("collector-cases.json").get(name);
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

  /** Whether an sdks list names Java (no list: every SDK). */
  static boolean namesJava(Object sdks) {
    return !(sdks instanceof List) || ((List<?>) sdks).contains("java");
  }

  static String attr(LogRecordData r, String key) {
    return r.getAttributes().get(AttributeKey.stringKey(key));
  }

  static String body(LogRecordData r) {
    return ((LogShape.Record) r).bodyText();
  }

  /** The records sent from {@code scope}, in order. */
  List<LogRecordData> from(String scope) {
    List<LogRecordData> out = new ArrayList<>();
    synchronized (sent) {
      for (LogRecordData r : sent) {
        if (scope.equals(r.getInstrumentationScopeInfo().getName())) {
          out.add(r);
        }
      }
    }
    return out;
  }
}
