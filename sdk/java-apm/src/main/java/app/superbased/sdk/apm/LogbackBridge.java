package app.superbased.sdk.apm;

import app.superbased.sdk.ApmSeam;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.LoggerContextListener;
import io.opentelemetry.instrumentation.logback.appender.v1_0.OpenTelemetryAppender;
import java.time.Duration;
import java.util.List;
import org.slf4j.LoggerFactory;

/**
 * The Logback appender: the upstream OpenTelemetry appender, subclassed so the
 * SDK's checks run before it maps a record. Loaded only when Logback is the
 * SLF4J binding.
 *
 * <p>It sits on the root logger beside the app's own appenders and never
 * changes a logger's level. A reset of the logger context (a reconfiguration,
 * as Spring Boot does at start) stops and detaches every appender; a
 * reset-resistant listener puts this one back.
 */
final class LogbackBridge {
  /** The appender's name on the root logger. */
  static final String APPENDER_NAME = "superbased";

  private LogbackBridge() {}

  /** Whether SLF4J is bound to Logback (this initialises SLF4J). */
  static boolean bound() {
    return LoggerFactory.getILoggerFactory() instanceof LoggerContext;
  }

  /**
   * The severity number the upstream appender gives {@code level}
   * (collector-cases.json, {@code level_mapping}): ERROR 17, WARN 13, INFO 9,
   * DEBUG 5, TRACE 1, anything else 0.
   */
  static int severity(Level level) {
    if (level == null) {
      return 0;
    }
    switch (level.toInt()) {
      case Level.ERROR_INT:
        return 17;
      case Level.WARN_INT:
        return 13;
      case Level.INFO_INT:
        return 9;
      case Level.DEBUG_INT:
        return 5;
      case Level.TRACE_INT:
      case Level.ALL_INT:
        return 1;
      default:
        return 0;
    }
  }

  /** Attach a started appender to the root logger. */
  static ApmSeam.Handle attach(ApmSeam.LogBridge bridge) {
    LoggerContext ctx = (LoggerContext) LoggerFactory.getILoggerFactory();
    Logger root = ctx.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    SbAppender appender = new SbAppender(bridge);
    appender.setContext(ctx);
    appender.begin();
    Keeper keeper = new Keeper(root, appender);
    ctx.addListener(keeper);
    root.addAppender(appender);
    return new Handle(ctx, root, appender, keeper);
  }

  /** The upstream appender with the SDK's checks in front. */
  static final class SbAppender extends OpenTelemetryAppender {
    private final ApmSeam.LogBridge bridge;

    SbAppender(ApmSeam.LogBridge bridge) {
      this.bridge = bridge;
      setName(APPENDER_NAME);
      setCaptureCodeAttributes(true);
      setCaptureExperimentalAttributes(false);
      setCaptureMarkerAttribute(false);
      setCaptureArguments(false);
      setCaptureLoggerContext(false);
      setCaptureEventName(false);
      boolean extras = bridge.logAttributes();
      setCaptureKeyValuePairAttributes(extras);
      if (extras) {
        setCaptureMdcAttributes("*");
      }
      // The replay queue is for an appender that starts before its
      // OpenTelemetry; this one is given its own right after start.
      setNumLogsCapturedBeforeOtelInstall(1);
    }

    /** Start, then hand over the SDK's OpenTelemetry (start makes the queue it needs). */
    void begin() {
      start();
      setOpenTelemetry(bridge.openTelemetry());
    }

    @Override
    protected void append(ILoggingEvent event) {
      try {
        if (event == null || !bridge.wants(event.getLoggerName(), severity(event.getLevel()))) {
          return;
        }
        String template = event.getMessage() == null ? "" : event.getMessage();
        bridge.withTemplate(template, () -> super.append(event));
      } catch (RuntimeException e) {
        // never break the app's logging
      }
    }
  }

  /** Puts the appender back after a reset of the logger context. */
  static final class Keeper implements LoggerContextListener {
    private final Logger root;
    private final SbAppender appender;
    private volatile boolean closed;

    Keeper(Logger root, SbAppender appender) {
      this.root = root;
      this.appender = appender;
    }

    @Override
    public boolean isResetResistant() {
      return true;
    }

    @Override
    public void onStart(LoggerContext context) {}

    @Override
    public void onReset(LoggerContext context) {
      if (closed) {
        return;
      }
      try {
        if (!appender.isStarted()) {
          appender.start();
        }
        if (root.getAppender(APPENDER_NAME) == null) {
          root.addAppender(appender);
        }
      } catch (RuntimeException e) {
        // a reset never fails the app
      }
    }

    @Override
    public void onStop(LoggerContext context) {}

    @Override
    public void onLevelChange(Logger logger, Level level) {}
  }

  private static final class Handle implements ApmSeam.Handle {
    private final LoggerContext ctx;
    private final Logger root;
    private final SbAppender appender;
    private final Keeper keeper;

    Handle(LoggerContext ctx, Logger root, SbAppender appender, Keeper keeper) {
      this.ctx = ctx;
      this.root = root;
      this.appender = appender;
      this.keeper = keeper;
    }

    @Override
    public List<String> names() {
      return List.of(Bridges.LOGBACK);
    }

    @Override
    public boolean flush(Duration timeout) {
      return true;
    }

    @Override
    public void close(Duration timeout) {
      keeper.closed = true;
      ctx.removeListener(keeper);
      root.detachAppender(appender);
      appender.stop();
    }
  }
}
