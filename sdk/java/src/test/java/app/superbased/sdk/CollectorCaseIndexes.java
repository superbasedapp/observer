package app.superbased.sdk;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.ArgumentsProvider;
import org.junit.jupiter.params.support.ParameterDeclarations;

/**
 * Supplies the indexes of the collector-cases.json cases that apply to Java
 * (a case's own {@code sdks}, when it has one), from the section named like
 * the test method, so each case runs as its own test around a fresh SDK.
 */
final class CollectorCaseIndexes implements ArgumentsProvider {
  @Override
  @SuppressWarnings("unchecked")
  public Stream<? extends Arguments> provideArguments(ParameterDeclarations parameters, ExtensionContext context)
      throws Exception {
    String section = context.getRequiredTestMethod().getName();
    Map<String, Object> sec = (Map<String, Object>) SdkTestBase.loadContract("collector-cases.json").get(section);
    if (sec == null) {
      throw new IllegalStateException("collector-cases.json has no section " + section);
    }
    List<Object> cases = (List<Object>) sec.get("cases");
    List<Arguments> out = new ArrayList<>();
    for (int i = 0; i < cases.size(); i++) {
      Map<String, Object> c = (Map<String, Object>) cases.get(i);
      if (SdkTestBase.namesJava(c.get("sdks"))) {
        out.add(Arguments.of(i));
      }
    }
    return out.stream();
  }
}
