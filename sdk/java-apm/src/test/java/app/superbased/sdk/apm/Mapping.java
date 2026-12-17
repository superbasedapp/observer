package app.superbased.sdk.apm;

/** Test access to the appenders' level mapping (the add-on's classes are package-private). */
public final class Mapping {
  private Mapping() {}

  /** What the Logback appender's early check reads {@code level} as. */
  public static int logback(ch.qos.logback.classic.Level level) {
    return LogbackBridge.severity(level);
  }

  /** What the Log4j2 appender's early check reads {@code level} as. */
  public static int log4j2(org.apache.logging.log4j.Level level) {
    return Log4j2Bridge.severity(level);
  }

  /** The appender name both bridges use on their root logger. */
  public static String appenderName() {
    return LogbackBridge.APPENDER_NAME;
  }
}
