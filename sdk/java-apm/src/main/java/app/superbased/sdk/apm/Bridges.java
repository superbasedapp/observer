package app.superbased.sdk.apm;

import app.superbased.sdk.ApmSeam;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * The log appenders that started, as one handle. It also answers which
 * logging library is in use, without loading the other one's classes.
 */
final class Bridges implements ApmSeam.Handle {
  static final String LOGBACK = "logback";
  static final String LOG4J2 = "log4j2";

  private final List<ApmSeam.Handle> started;

  Bridges(List<ApmSeam.Handle> started) {
    this.started = List.copyOf(started);
  }

  @Override
  public List<String> names() {
    List<String> out = new ArrayList<>();
    for (ApmSeam.Handle h : started) {
      out.addAll(h.names());
    }
    return out;
  }

  @Override
  public boolean flush(Duration timeout) {
    return true;
  }

  @Override
  public void close(Duration timeout) {
    for (ApmSeam.Handle h : started) {
      try {
        h.close(timeout);
      } catch (RuntimeException | LinkageError e) {
        // closing one never stops the others
      }
    }
  }

  /** Logback is on the class path and SLF4J is bound to it. */
  static boolean logbackInUse() {
    if (!present("ch.qos.logback.classic.LoggerContext") || !present("org.slf4j.LoggerFactory")) {
      return false;
    }
    try {
      return LogbackBridge.bound();
    } catch (RuntimeException | LinkageError e) {
      return false;
    }
  }

  /** Log4j2's core is on the class path and the Log4j API is bound to it. */
  static boolean log4j2InUse() {
    if (!present("org.apache.logging.log4j.core.LoggerContext")) {
      return false;
    }
    try {
      return Log4j2Bridge.bound();
    } catch (RuntimeException | LinkageError e) {
      return false;
    }
  }

  private static boolean present(String cls) {
    try {
      Class.forName(cls, false, Bridges.class.getClassLoader());
      return true;
    } catch (ClassNotFoundException | LinkageError e) {
      return false;
    }
  }
}
