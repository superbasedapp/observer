package app.superbased.sdk;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.logging.Formatter;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;

/**
 * The built-in {@code java.util.logging} capture: one handler on the root
 * logger that hands each record to the running {@link LogCollector}. The
 * root logger's level still applies (the SDK never changes it). Level
 * mapping: SEVERE 17, WARNING 13, INFO 9, CONFIG 8, FINE 5, FINER 2, FINEST
 * 1; severity_text is the level's own name.
 */
final class JulHandler extends Handler {
  static final JulHandler INSTANCE = new JulHandler();

  private static final Formatter FORMATTER = new SimpleFormatter();
  private static final StackWalker WALKER = StackWalker.getInstance();

  /** Frames of the logging machinery and its facades, skipped to find the caller. */
  private static final List<String> LOGGING_PREFIXES =
      List.of(
          "java.util.logging.",
          "sun.util.logging.",
          "jdk.internal.logger.",
          "java.lang.System$Logger",
          "org.slf4j.",
          "org.apache.commons.logging.",
          "org.jboss.logging.",
          "org.apache.logging.log4j.jul.");

  private volatile LogCollector collector;
  private boolean attached;

  private JulHandler() {
    setLevel(Level.ALL);
  }

  /** Point the handler at {@code c} and attach it to the root logger (once). */
  static synchronized void attach(LogCollector c) {
    INSTANCE.collector = c;
    if (!INSTANCE.attached) {
      Logger.getLogger("").addHandler(INSTANCE);
      INSTANCE.attached = true;
    }
  }

  /** Detach from the root logger. */
  static synchronized void detach() {
    INSTANCE.collector = null;
    if (INSTANCE.attached) {
      Logger.getLogger("").removeHandler(INSTANCE);
      INSTANCE.attached = false;
    }
  }

  static synchronized boolean attached() {
    return INSTANCE.attached;
  }

  /** The severity number of a JUL level (a custom level by its value). */
  static int severityOf(Level level) {
    if (level == null) {
      return 0;
    }
    int v = level.intValue();
    if (v >= Level.SEVERE.intValue()) {
      return 17;
    }
    if (v >= Level.WARNING.intValue()) {
      return 13;
    }
    if (v >= Level.INFO.intValue()) {
      return 9;
    }
    if (v >= Level.CONFIG.intValue()) {
      return 8;
    }
    if (v >= Level.FINE.intValue()) {
      return 5;
    }
    if (v >= Level.FINER.intValue()) {
      return 2;
    }
    return 1;
  }

  @Override
  public void publish(LogRecord r) {
    LogCollector c = collector;
    if (c == null || r == null) {
      return;
    }
    try {
      String name = r.getLoggerName() == null ? "" : r.getLoggerName();
      if (LogRules.selfLogger(name) || LogRules.inExport()) {
        c.countSelf();
        return;
      }
      int sev = severityOf(r.getLevel());
      SpanContext sc = Span.current().getSpanContext();
      if (!c.wants(sev, sc)) {
        return;
      }
      LogShape.In in = new LogShape.In();
      in.scope = name;
      in.severity = sev;
      in.severityText = r.getLevel().getName();
      in.template = r.getMessage() == null ? "" : r.getMessage();
      in.bodySupplier = () -> format(r);
      in.codeSupplier = JulHandler::callerLocation;
      in.thrown = r.getThrown();
      in.spanContext = sc;
      Instant at = r.getInstant();
      in.timestampNanos = TimeUnit.SECONDS.toNanos(at.getEpochSecond()) + at.getNano();
      in.observedNanos = c.nowNanos();
      c.offer(in);
    } catch (RuntimeException e) {
      Export.STATS.noteError("log handler: " + e);
    }
  }

  private static String format(LogRecord r) {
    try {
      return FORMATTER.formatMessage(r);
    } catch (RuntimeException e) {
      return r.getMessage();
    }
  }

  /** The code location of the logging call: the first frame past the logging machinery. */
  static Map<String, Object> callerLocation() {
    Optional<StackWalker.StackFrame> f =
        WALKER.walk(
            s -> {
              boolean[] seen = {false};
              return s.filter(
                      fr -> {
                        boolean logging = isLogging(fr.getClassName());
                        if (logging) {
                          seen[0] = true;
                          return false;
                        }
                        return seen[0];
                      })
                  .findFirst();
            });
    if (f.isEmpty()) {
      return Map.of();
    }
    StackWalker.StackFrame fr = f.get();
    Map<String, Object> out = new LinkedHashMap<>();
    out.put(LogShape.CODE_FUNCTION_NAME, fr.getClassName() + "." + fr.getMethodName());
    if (fr.getFileName() != null) {
      out.put(LogShape.CODE_FILE_PATH, fr.getFileName());
    }
    if (fr.getLineNumber() > 0) {
      out.put(LogShape.CODE_LINE_NUMBER, (long) fr.getLineNumber());
    }
    return out;
  }

  private static boolean isLogging(String cls) {
    for (String p : LOGGING_PREFIXES) {
      if (cls.startsWith(p)) {
        return true;
      }
    }
    return false;
  }

  @Override
  public void flush() {}

  @Override
  public void close() {}
}
