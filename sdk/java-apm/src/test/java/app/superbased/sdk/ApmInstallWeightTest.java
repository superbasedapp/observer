package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The add-on's side of the no-bloat gate (collector-cases.json section
 * install_weight, row java): the names the add-on adds over the core, as
 * {@code mvn dependency:list -DincludeScope=runtime} resolves them, are all
 * on addon_allowed, and the add-on never moves the core's OpenTelemetry
 * train (addon_rule). The core's own count and size are checked in sdk/java.
 */
@SuppressWarnings("unchecked")
class ApmInstallWeightTest {
  static final Pattern LINE =
      Pattern.compile("^\\s*([^:\\s]+):([^:\\s]+):jar:([^:\\s]+):(\\w+):(.+?)(?:\\s+--\\s+module\\s+.*)?$");

  static final String CORE = "app.superbased:superbased-sdk";

  /** groupId:artifactId to version, for each resolved jar. */
  static Map<String, String> resolved() throws IOException {
    String p = System.getProperty("superbased.deps.file");
    Path file = Path.of(p == null || p.isEmpty() ? "target/runtime-deps.txt" : p);
    Map<String, String> out = new TreeMap<>();
    for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
      Matcher m = LINE.matcher(line);
      if (m.matches()) {
        out.put(m.group(1) + ":" + m.group(2), m.group(3));
      }
    }
    return out;
  }

  /** A property of a pom, read as text (the poms keep each on one line). */
  static String pomProperty(String pomProperty, String name) throws IOException {
    String p = System.getProperty(pomProperty);
    String pom = Files.readString(Path.of(p), StandardCharsets.UTF_8);
    Matcher m = Pattern.compile("<" + Pattern.quote(name) + ">([^<]+)</" + Pattern.quote(name) + ">").matcher(pom);
    assertTrue(m.find(), name + " in " + p);
    return m.group(1).strip();
  }

  @Test
  void install_weight() throws IOException {
    Map<String, Object> java =
        (Map<String, Object>) ((Map<String, Object>) ApmTestBase.loadContract("collector-cases.json").get("install_weight")).get("java");
    Map<String, String> deps = resolved();
    assertTrue(deps.containsKey(CORE), "the add-on depends on the core: " + deps.keySet());
    deps.remove(CORE);

    TreeSet<String> extra = new TreeSet<>(deps.keySet());
    extra.removeAll((List<String>) java.get("allowed"));
    TreeSet<String> notAllowed = new TreeSet<>(extra);
    notAllowed.removeAll((List<String>) java.get("addon_allowed"));
    assertTrue(notAllowed.isEmpty(), "the add-on adds names not on addon_allowed: " + notAllowed);
    for (String need :
        List.of(
            "io.opentelemetry.instrumentation:opentelemetry-runtime-telemetry-java17",
            "io.opentelemetry.instrumentation:opentelemetry-logback-appender-1.0",
            "io.opentelemetry.instrumentation:opentelemetry-log4j-appender-2.17")) {
      assertTrue(deps.containsKey(need), need);
    }
    for (String app : List.of("ch.qos.logback:logback-classic", "org.apache.logging.log4j:log4j-core", "org.slf4j:slf4j-api")) {
      assertFalse(deps.containsKey(app), app + " is the app's own (provided), never pulled in");
    }

    // The core's OpenTelemetry train: the same version in both poms, and every
    // io.opentelemetry jar the add-on resolves is on it.
    String otel = pomProperty("superbased.core.pom", "otel.version");
    assertEquals(otel, pomProperty("superbased.apm.pom", "otel.version"), "the add-on pins the core's OpenTelemetry");
    String instrumentation = pomProperty("superbased.apm.pom", "otel.instrumentation.version");
    assertTrue(((String) java.get("addon_rule")).contains(instrumentation), "addon_rule names " + instrumentation);
    for (Map.Entry<String, String> e : deps.entrySet()) {
      String g = e.getKey().substring(0, e.getKey().indexOf(':'));
      if (g.equals("io.opentelemetry")) {
        assertEquals(otel, e.getValue().replace("-alpha", ""), e.getKey());
      } else if (g.equals("io.opentelemetry.instrumentation")) {
        assertEquals(instrumentation.replace("-alpha", ""), e.getValue().replace("-alpha", ""), e.getKey());
      }
    }
  }
}
