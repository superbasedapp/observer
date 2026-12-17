package app.superbased.sdk;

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
 * The no-bloat gate (sdk/contract collector-cases.json section
 * install_weight, row java): the core's runtime dependency set, as
 * {@code mvn dependency:list -DincludeScope=runtime} resolves it (the build
 * writes it to target/runtime-deps.txt), has only allowed names, at most
 * max_count of them, and at most max_bytes of jars.
 */
class InstallWeightTest {
  /** One line of dependency:list with absolute file names. */
  static final Pattern LINE =
      Pattern.compile("^\\s*([^:\\s]+):([^:\\s]+):jar:([^:\\s]+):(\\w+):(.+?)(?:\\s+--\\s+module\\s+.*)?$");

  /** groupId:artifactId to {version, path} of each resolved jar. */
  static Map<String, String[]> resolved(Path file) throws IOException {
    Map<String, String[]> out = new TreeMap<>();
    for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
      Matcher m = LINE.matcher(line);
      if (m.matches()) {
        out.put(m.group(1) + ":" + m.group(2), new String[] {m.group(3), m.group(5).strip()});
      }
    }
    return out;
  }

  static Path depsFile() {
    String p = System.getProperty("superbased.deps.file");
    return Path.of(p == null || p.isEmpty() ? "target/runtime-deps.txt" : p);
  }

  @Test
  @SuppressWarnings("unchecked")
  void install_weight() throws IOException {
    Map<String, Object> java =
        (Map<String, Object>) ((Map<String, Object>) SdkTestBase.loadContract("collector-cases.json").get("install_weight")).get("java");
    Map<String, String[]> deps = resolved(depsFile());
    assertTrue(!deps.isEmpty(), "no dependency list at " + depsFile());
    List<Object> allowed = (List<Object>) java.get("allowed");
    TreeSet<String> extra = new TreeSet<>(deps.keySet());
    extra.removeAll(new TreeSet<>((List<String>) (List<?>) allowed));
    assertTrue(extra.isEmpty(), "dependencies not on the allowed list: " + extra + " (a deliberate change edits the baseline in collector-cases.json)");
    long maxCount = ((Number) java.get("max_count")).longValue();
    assertTrue(deps.size() <= maxCount, deps.size() + " runtime dependencies, at most " + maxCount + ": " + deps.keySet());
    long bytes = 0;
    for (String[] v : deps.values()) {
      bytes += Files.size(Path.of(v[1]));
    }
    long maxBytes = ((Number) java.get("max_bytes")).longValue();
    assertTrue(bytes <= maxBytes, bytes + " bytes of runtime jars, at most " + maxBytes);
  }
}
