package app.superbased.sdk;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.common.Value;
import io.opentelemetry.api.logs.Severity;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.sdk.common.InstrumentationScopeInfo;
import io.opentelemetry.sdk.logs.data.Body;
import io.opentelemetry.sdk.logs.data.LogRecordData;
import io.opentelemetry.sdk.resources.Resource;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.BiFunction;
import java.util.regex.Pattern;

/**
 * What a log record carries out of the process (sdk/contract
 * collector-cases.json sections log_record, content, exceptions and
 * stacktrace_cap): the body cap, capture_content, the mask hook, the
 * exception attributes, the stack-trace cap and the extras rules.
 */
final class LogShape {
  static final String EXCEPTION_TYPE = "exception.type";
  static final String EXCEPTION_MESSAGE = "exception.message";
  static final String EXCEPTION_STACKTRACE = "exception.stacktrace";
  static final String CODE_FUNCTION_NAME = "code.function.name";
  static final String CODE_FILE_PATH = "code.file.path";
  static final String CODE_LINE_NUMBER = "code.line.number";

  /** The attributes a record carries without log_attributes (current and older code spellings). */
  static final Set<String> ALLOWED =
      Set.of(
          EXCEPTION_TYPE,
          EXCEPTION_MESSAGE,
          EXCEPTION_STACKTRACE,
          CODE_FUNCTION_NAME,
          CODE_FILE_PATH,
          CODE_LINE_NUMBER,
          "code.function",
          "code.filepath",
          "code.lineno",
          "code.namespace");

  /** The drop summary's attributes: only the SDK sets them. */
  static final List<String> SDK_OWNED =
      List.of(
          "sbo.logs.dropped.rate_cap",
          "sbo.logs.dropped.duplicate",
          "sbo.logs.dropped.queue_full",
          "sbo.logs.dropped.paused");

  /** The mask hook's key for the body. */
  static final String BODY_KEY = "log.body";

  static final int MAX_STACK_LINES = 300;
  static final int MAX_STACK_CHARS = 16384;
  static final String STACK_MARKER_TAIL = "\n" + Pipeline.TRUNCATED_MARK;

  static final int MAX_EXTRAS = 32;
  static final int MAX_EXTRA_KEY_CHARS = 128;
  static final int MAX_EXTRA_VALUE_CHARS = 512;

  private LogShape() {}

  /** The content rules for one collector. */
  static final class Rules {
    final boolean captureContent;
    final BiFunction<Object, String, Object> mask;
    final int bodyMaxChars;
    final boolean logAttributes;

    Rules(boolean captureContent, BiFunction<Object, String, Object> mask, int bodyMaxChars, boolean logAttributes) {
      this.captureContent = captureContent;
      this.mask = mask;
      this.bodyMaxChars = bodyMaxChars;
      this.logAttributes = logAttributes;
    }
  }

  /** {@code s} capped at {@code max} code points, plus the mark when cut. */
  static String cap(String s, int max) {
    if (s == null || s.codePointCount(0, s.length()) <= max) {
      return s;
    }
    return Util.head(s, max) + Pipeline.TRUNCATED_MARK;
  }

  /**
   * The stack-trace cap for a runtime that prints the innermost frame first
   * (the JVM): the first 300 lines, then the first 16384 code points, then
   * the tail marker. A stack within both bounds is unchanged.
   */
  static String capStack(String stack) {
    if (stack == null) {
      return null;
    }
    boolean cut = false;
    String s = stack;
    int lines = 1;
    int at = -1;
    for (int i = 0; i < s.length(); i++) {
      if (s.charAt(i) == '\n') {
        if (lines == MAX_STACK_LINES) {
          at = i;
          break;
        }
        lines++;
      }
    }
    if (at >= 0) {
      s = s.substring(0, at);
      cut = true;
    }
    if (s.codePointCount(0, s.length()) > MAX_STACK_CHARS) {
      s = Util.head(s, MAX_STACK_CHARS);
      cut = true;
    }
    return cut ? s + STACK_MARKER_TAIL : stack;
  }

  /** printStackTrace's rendering, unedited (Caused by included). */
  static String stackOf(Throwable t) {
    StringWriter sw = new StringWriter();
    try (PrintWriter pw = new PrintWriter(sw)) {
      t.printStackTrace(pw);
    } catch (RuntimeException e) {
      return t.toString();
    }
    return sw.toString();
  }

  /**
   * printStackTrace's layout with every message left out (contract content,
   * capture_content off): each exception line (the head, each "Caused by:",
   * each "Suppressed:", a circular reference) carries the class name alone;
   * the frames, the "... n more" lines and the line separator are
   * printStackTrace's own, so the server reads the same top frame.
   */
  static String bareStackOf(Throwable t) {
    StringBuilder out = new StringBuilder();
    String nl = System.lineSeparator();
    Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
    seen.add(t);
    try {
      out.append(t.getClass().getName()).append(nl);
      StackTraceElement[] trace = t.getStackTrace();
      for (StackTraceElement f : trace) {
        out.append("\tat ").append(f).append(nl);
      }
      for (Throwable se : t.getSuppressed()) {
        bareEnclosed(out, se, trace, "Suppressed: ", "\t", seen, nl);
      }
      if (t.getCause() != null) {
        bareEnclosed(out, t.getCause(), trace, "Caused by: ", "", seen, nl);
      }
    } catch (RuntimeException e) {
      return t.getClass().getName() + nl;
    }
    return out.toString();
  }

  private static void bareEnclosed(
      StringBuilder out, Throwable t, StackTraceElement[] enclosing, String caption, String prefix, Set<Throwable> seen, String nl) {
    String name = t.getClass().getName();
    if (!seen.add(t)) {
      out.append(prefix).append(caption).append("[CIRCULAR REFERENCE: ").append(name).append(']').append(nl);
      return;
    }
    StackTraceElement[] trace = t.getStackTrace();
    int m = trace.length - 1;
    int n = enclosing.length - 1;
    while (m >= 0 && n >= 0 && trace[m].equals(enclosing[n])) {
      m--;
      n--;
    }
    int common = trace.length - 1 - m;
    out.append(prefix).append(caption).append(name).append(nl);
    for (int i = 0; i <= m; i++) {
      out.append(prefix).append("\tat ").append(trace[i]).append(nl);
    }
    if (common != 0) {
      out.append(prefix).append("\t... ").append(common).append(" more").append(nl);
    }
    for (Throwable se : t.getSuppressed()) {
      bareEnclosed(out, se, trace, "Suppressed: ", prefix + "\t", seen, nl);
    }
    if (t.getCause() != null) {
      bareEnclosed(out, t.getCause(), trace, "Caused by: ", prefix, seen, nl);
    }
  }

  /** A frame line in a rendered JVM stack ("\tat ...", "\t... 2 more", "\t... 2 common frames omitted"). */
  private static final Pattern FRAME_LINE = Pattern.compile("^\\s+(?:at \\S.*|\\.\\.\\. \\d+ (?:more|common frames omitted))$");

  /**
   * A rendered stack (Logback's or Log4j2's record, where only the text is
   * left) with every message taken out (contract content, capture_content
   * off): the type, then the frame lines that directly follow the head line
   * ("Type: message", over as many lines as the message has). The head is
   * found from the message the record carries; nothing that is not provably
   * a frame leaves: "Caused by:" ends the frames, so a cause's part is left
   * out, and a head that cannot be found gives the type alone.
   */
  static String stackWithoutMessages(String stack, String type, String message) {
    String[] lines = stack.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
    int last = lines.length;
    if (last > 1 && lines[last - 1].isEmpty()) {
      last--; // printStackTrace ends with a line separator
    }
    String msg = message == null ? "" : message.replace("\r\n", "\n").replace('\r', '\n');
    int head = 0;
    StringBuilder h = new StringBuilder();
    for (int k = 1; k <= Math.min(last, MAX_STACK_LINES); k++) {
      if (k > 1) {
        h.append('\n');
      }
      h.append(lines[k - 1]);
      if (k < last && !FRAME_LINE.matcher(lines[k]).matches()) {
        continue;
      }
      if (isHead(h.toString(), lines[0], msg)) {
        head = k;
      }
    }
    StringBuilder out = new StringBuilder();
    if (type != null) {
      out.append(type);
    }
    if (head > 0) {
      for (int i = head; i < last && FRAME_LINE.matcher(lines[i]).matches(); i++) {
        out.append(out.length() == 0 ? "" : "\n").append(lines[i]);
      }
    }
    if (out.length() > 0 && last < lines.length) {
      out.append('\n');
    }
    return out.toString();
  }

  private static boolean isHead(String head, String first, String message) {
    if (message.isEmpty()) {
      return head.indexOf('\n') < 0 && !head.contains(": "); // the type alone
    }
    if (head.equals(message)) {
      return true;
    }
    for (int i = first.indexOf(": "); i >= 0; i = first.indexOf(": ", i + 1)) {
      String said = head.substring(i + 2);
      if (said.equals(message) || message.startsWith(said + ": ") || message.endsWith(" " + said)) {
        return true;
      }
    }
    return false;
  }

  /** The value after the mask hook: {keep, value}. A raising hook counts mask_errors. */
  static Object[] masked(Rules r, Object value, String key) {
    if (r.mask == null || value == null) {
      return new Object[] {value != null, value};
    }
    Object v;
    try {
      v = r.mask.apply(value, key);
    } catch (RuntimeException e) {
      synchronized (Pipeline.COUNTERS) {
        Pipeline.COUNTERS.maskErrors++;
        Pipeline.COUNTERS.error("mask(" + key + "): " + e);
      }
      return new Object[] {false, null};
    }
    return v == null ? new Object[] {false, null} : new Object[] {true, v};
  }

  /** A masked string value, capped at {@code max} code points; null when dropped. */
  private static String content(Rules r, String value, String key, int max) {
    Object[] m = masked(r, value, key);
    if (!(Boolean) m[0]) {
      return null;
    }
    String s = m[1] instanceof String ? (String) m[1] : stringify(m[1]);
    return max > 0 ? cap(s, max) : s;
  }

  /** A scalar as its text, anything else as compact JSON. */
  static String stringify(Object v) {
    if (v == null) {
      return "null";
    }
    if (v instanceof String || v instanceof Number || v instanceof Boolean || v instanceof Character) {
      return String.valueOf(v);
    }
    if (v instanceof Map || v instanceof Collection || v.getClass().isArray()) {
      try {
        return Json.write(v);
      } catch (RuntimeException e) {
        return String.valueOf(v);
      }
    }
    return String.valueOf(v);
  }

  /** One record as a bridge hands it over, before shaping. */
  static final class In {
    String scope = "";
    int severity;
    String severityText = "";
    /** The message before formatting (the duplicate check's template); null: the body. */
    String template;
    /** The formatted message; null when there is none. */
    String body;
    /** Formats the body when the record is kept (null: {@link #body} as given). */
    java.util.function.Supplier<String> bodySupplier;
    /** Finds the code location when the record is kept (null: {@link #code} as given). */
    java.util.function.Supplier<Map<String, Object>> codeSupplier;
    Throwable thrown;
    String exceptionType;
    String exceptionMessage;
    String exceptionStack;
    /** Code location and other allowed attributes the bridge set (not content). */
    Map<String, Object> code = Map.of();
    /** The logger's extra fields (sent only with log_attributes). */
    Map<String, Object> extras = Map.of();
    SpanContext spanContext = SpanContext.getInvalid();
    long timestampNanos;
    long observedNanos;
    boolean uncaught;

    String template() {
      if (template != null) {
        return template;
      }
      return body == null ? "" : body;
    }

    /** The exception type, from the attributes or the throwable. */
    String exceptionType() {
      if (exceptionType != null) {
        return exceptionType;
      }
      return thrown == null ? null : thrown.getClass().getName();
    }
  }

  /** The OTLP record for {@code in} under {@code r}. */
  static LogRecordData shape(In in, Rules r, Resource resource) {
    AttributesBuilder attrs = Attributes.builder();
    String type = in.exceptionType();
    String excMessage = in.exceptionMessage;
    if (in.thrown != null && excMessage == null) {
      excMessage = in.thrown.getMessage();
    }
    // capture_content off: the stack without its messages (built from the
    // throwable where there is one, else from the text), before the mask.
    String stack = null;
    if (in.exceptionStack != null) {
      stack = r.captureContent ? in.exceptionStack : stackWithoutMessages(in.exceptionStack, type, excMessage);
    } else if (in.thrown != null) {
      stack = r.captureContent ? stackOf(in.thrown) : bareStackOf(in.thrown);
    }
    if (type != null) {
      attrs.put(EXCEPTION_TYPE, type);
    }
    String body = in.body;
    if (in.uncaught && type != null) {
      body = in.thrown != null && in.thrown.getMessage() == null ? type : type + ": " + excMessage;
    }
    if (r.captureContent) {
      body = body == null ? null : content(r, body, BODY_KEY, r.bodyMaxChars);
      String m = excMessage == null ? null : content(r, excMessage, EXCEPTION_MESSAGE, r.bodyMaxChars);
      if (m != null) {
        attrs.put(EXCEPTION_MESSAGE, m);
      }
    } else {
      body = null;
    }
    if (stack != null) {
      Object[] ms = masked(r, stack, EXCEPTION_STACKTRACE);
      if ((Boolean) ms[0]) {
        String st = ms[1] instanceof String ? (String) ms[1] : stringify(ms[1]);
        attrs.put(EXCEPTION_STACKTRACE, capStack(st));
      }
    }
    for (Map.Entry<String, Object> e : in.code.entrySet()) {
      Object v = e.getValue();
      if (!ALLOWED.contains(e.getKey()) || v == null || e.getKey().startsWith("exception.")) {
        continue;
      }
      if (v instanceof Long || v instanceof Integer || v instanceof Short) {
        attrs.put(AttributeKey.longKey(e.getKey()), ((Number) v).longValue());
      } else {
        attrs.put(e.getKey(), String.valueOf(v));
      }
    }
    // Extras are content: with capture_content off none leaves, even with
    // log_attributes on (ruling L-494).
    if (r.captureContent && r.logAttributes && !in.extras.isEmpty()) {
      TreeMap<String, Object> sorted = new TreeMap<>();
      for (Map.Entry<String, Object> e : in.extras.entrySet()) {
        String k = e.getKey();
        if (k == null
            || k.isEmpty()
            || k.codePointCount(0, k.length()) > MAX_EXTRA_KEY_CHARS
            || ALLOWED.contains(k)
            || SDK_OWNED.contains(k)) {
          continue;
        }
        sorted.put(k, e.getValue());
      }
      int n = 0;
      for (Map.Entry<String, Object> e : sorted.entrySet()) {
        if (n == MAX_EXTRAS) {
          break;
        }
        n++;
        Object[] m = masked(r, e.getValue(), e.getKey());
        if (!(Boolean) m[0]) {
          continue;
        }
        attrs.put(e.getKey(), cap(stringify(m[1]), MAX_EXTRA_VALUE_CHARS));
      }
    }
    return new Record(
        resource,
        InstrumentationScopeInfo.create(in.scope == null ? "" : in.scope),
        in.timestampNanos,
        in.observedNanos,
        in.spanContext,
        in.severity,
        in.severityText,
        body,
        attrs.build());
  }

  /** The drop summary's record. */
  static LogRecordData summary(LogRules.Pending p, long logRate, Resource resource, long nowNanos) {
    Attributes attrs =
        Attributes.builder()
            .put(AttributeKey.longKey(SDK_OWNED.get(0)), p.rateCap)
            .put(AttributeKey.longKey(SDK_OWNED.get(1)), p.duplicate)
            .put(AttributeKey.longKey(SDK_OWNED.get(2)), p.queueFull)
            .put(AttributeKey.longKey(SDK_OWNED.get(3)), p.paused)
            .build();
    return new Record(
        resource,
        InstrumentationScopeInfo.create(LogRules.SUMMARY_SCOPE),
        nowNanos,
        nowNanos,
        SpanContext.getInvalid(),
        CollectorSettings.SEV_WARN,
        "WARN",
        LogRules.summaryBody(p, logRate),
        attrs);
  }

  /** An immutable OTLP log record. */
  static final class Record implements LogRecordData {
    private final Resource resource;
    private final InstrumentationScopeInfo scope;
    private final long timestamp;
    private final long observed;
    private final SpanContext spanContext;
    private final int severity;
    private final String severityText;
    private final String body;
    private final Attributes attributes;

    Record(
        Resource resource,
        InstrumentationScopeInfo scope,
        long timestamp,
        long observed,
        SpanContext spanContext,
        int severity,
        String severityText,
        String body,
        Attributes attributes) {
      this.resource = resource;
      this.scope = scope;
      this.timestamp = timestamp;
      this.observed = observed;
      this.spanContext = spanContext == null ? SpanContext.getInvalid() : spanContext;
      this.severity = severity;
      this.severityText = severityText == null ? "" : severityText;
      this.body = body;
      this.attributes = attributes;
    }

    @Override
    public Resource getResource() {
      return resource;
    }

    @Override
    public InstrumentationScopeInfo getInstrumentationScopeInfo() {
      return scope;
    }

    @Override
    public long getTimestampEpochNanos() {
      return timestamp;
    }

    @Override
    public long getObservedTimestampEpochNanos() {
      return observed;
    }

    @Override
    public SpanContext getSpanContext() {
      return spanContext;
    }

    @Override
    public Severity getSeverity() {
      return severityOf(severity);
    }

    @Override
    public String getSeverityText() {
      return severityText;
    }

    /** The body text, or null when the record has none. */
    String bodyText() {
      return body;
    }

    @Override
    @SuppressWarnings("deprecation")
    public Body getBody() {
      return body == null ? Body.empty() : Body.string(body);
    }

    @Override
    public Value<?> getBodyValue() {
      return body == null ? null : Value.of(body);
    }

    @Override
    public Attributes getAttributes() {
      return attributes;
    }

    @Override
    public int getTotalAttributeCount() {
      return attributes.size();
    }
  }

  private static final Severity[] BY_NUMBER = new Severity[25];

  static {
    for (Severity s : Severity.values()) {
      int n = s.getSeverityNumber();
      if (n >= 0 && n < BY_NUMBER.length) {
        BY_NUMBER[n] = s;
      }
    }
  }

  /** The Severity of a number (UNDEFINED_SEVERITY_NUMBER outside 1..24). */
  static Severity severityOf(int n) {
    Severity s = n >= 0 && n < BY_NUMBER.length ? BY_NUMBER[n] : null;
    return s == null ? Severity.UNDEFINED_SEVERITY_NUMBER : s;
  }

  /** The attributes of an upstream bridge's record, split into exception, code and extra fields. */
  static void splitAttributes(Attributes a, In in) {
    if (a == null || a.isEmpty()) {
      return;
    }
    Map<String, Object> code = new TreeMap<>();
    Map<String, Object> extras = new TreeMap<>();
    a.forEach(
        (k, v) -> {
          String name = k.getKey();
          switch (name) {
            case EXCEPTION_TYPE:
              in.exceptionType = String.valueOf(v);
              break;
            case EXCEPTION_MESSAGE:
              in.exceptionMessage = String.valueOf(v);
              break;
            case EXCEPTION_STACKTRACE:
              in.exceptionStack = String.valueOf(v);
              break;
            default:
              if (ALLOWED.contains(name)) {
                code.put(name, v);
              } else {
                extras.put(name, v instanceof List ? new ArrayList<>((List<?>) v) : v);
              }
          }
        });
    in.code = code;
    in.extras = extras;
  }
}
