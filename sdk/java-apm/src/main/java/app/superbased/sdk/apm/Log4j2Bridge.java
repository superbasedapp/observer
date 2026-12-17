package app.superbased.sdk.apm;

import app.superbased.sdk.ApmSeam;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.ContextKey;
import io.opentelemetry.context.Scope;
import io.opentelemetry.instrumentation.log4j.appender.v2_17.OpenTelemetryAppender;
import java.beans.PropertyChangeEvent;
import java.beans.PropertyChangeListener;
import java.time.Duration;
import java.util.List;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configuration;
import org.apache.logging.log4j.core.config.LoggerConfig;
import org.apache.logging.log4j.core.config.Property;
import org.apache.logging.log4j.message.Message;

/**
 * The Log4j2 appender. The upstream OpenTelemetry appender cannot be
 * subclassed, so this appender runs the SDK's checks and then hands the event
 * to it. Loaded only when the Log4j API is bound to Log4j2's core.
 *
 * <p>It sits on the root logger beside the app's own appenders and never
 * changes a logger's level. A new configuration (a reload, or a framework
 * that configures Log4j2 at start) replaces the root logger; a listener puts
 * this appender on the new one.
 */
final class Log4j2Bridge {
  /** The appender's name on the root logger. */
  static final String APPENDER_NAME = "superbased";

  /**
   * Set while the upstream appender runs on the root context. Outside a span
   * the upstream appender would look for trace ids in the event's context
   * data, through a class from a jar the add-on leaves out (and the SDK
   * reads the trace from the context, never from context data). A context
   * that is not the root one skips that look.
   */
  private static final ContextKey<Boolean> NOT_ROOT = ContextKey.named("superbased.log4j2");

  private Log4j2Bridge() {}

  /** Whether the Log4j API is bound to Log4j2's core (this initialises Log4j2). */
  static boolean bound() {
    return LogManager.getContext(false) instanceof LoggerContext;
  }

  /**
   * The severity number the upstream appender gives {@code level}
   * (collector-cases.json, {@code level_mapping}): FATAL 21, ERROR 17, WARN
   * 13, INFO 9, DEBUG 5, TRACE 1, OFF 0. A custom level maps as its standard
   * level.
   */
  static int severity(Level level) {
    if (level == null) {
      return 0;
    }
    switch (level.getStandardLevel()) {
      case FATAL:
        return 21;
      case ERROR:
        return 17;
      case WARN:
        return 13;
      case INFO:
        return 9;
      case DEBUG:
        return 5;
      case TRACE:
      case ALL:
        return 1;
      default:
        return 0;
    }
  }

  /**
   * The duplicate check's template: the message's format, else its text.
   * {@code getFormat()} is deprecated from Log4j 2.24 but is still the one
   * way to read a parameterized message's pattern, on every 2.17+ release.
   */
  @SuppressWarnings("deprecation")
  static String template(Message m) {
    if (m == null) {
      return "";
    }
    String f = m.getFormat();
    if (f == null || f.isEmpty()) {
      f = m.getFormattedMessage();
    }
    return f == null ? "" : f;
  }

  /** Attach a started appender to the root logger. */
  static ApmSeam.Handle attach(ApmSeam.LogBridge bridge) {
    LoggerContext ctx = (LoggerContext) LogManager.getContext(false);
    SbAppender appender = new SbAppender(bridge);
    appender.start();
    Keeper keeper = new Keeper(ctx, appender);
    ctx.addPropertyChangeListener(keeper);
    if (addTo(ctx.getConfiguration(), appender)) {
      ctx.updateLoggers();
    }
    return new Handle(ctx, appender, keeper);
  }

  /** True when the appender was added (it was not on the root logger yet). */
  private static boolean addTo(Configuration cfg, SbAppender appender) {
    if (!appender.isStarted()) {
      appender.start();
    }
    LoggerConfig root = cfg.getRootLogger();
    if (root.getAppenders().containsKey(APPENDER_NAME)) {
      return false;
    }
    root.addAppender(appender, null, null);
    return true;
  }

  /** The SDK's checks, then the upstream appender. */
  static final class SbAppender extends AbstractAppender {
    private final ApmSeam.LogBridge bridge;
    private final OpenTelemetryAppender upstream;

    SbAppender(ApmSeam.LogBridge bridge) {
      super(APPENDER_NAME, null, null, true, Property.EMPTY_ARRAY);
      this.bridge = bridge;
      boolean extras = bridge.logAttributes();
      this.upstream =
          OpenTelemetryAppender.builder()
              .setName(APPENDER_NAME + "-otel")
              .captureCodeAttributes(true)
              .setCaptureExperimentalAttributes(false)
              .setCaptureMapMessageAttributes(false)
              .setCaptureMarkerAttribute(false)
              .setCaptureEventName(false)
              .setCaptureContextDataAttributes(extras ? "*" : "")
              .setNumLogsCapturedBeforeOtelInstall(1)
              .setOpenTelemetry(bridge.openTelemetry())
              .build();
      this.upstream.start();
    }

    @Override
    public void append(LogEvent event) {
      try {
        if (event == null || !bridge.wants(event.getLoggerName(), severity(event.getLevel()))) {
          return;
        }
        bridge.withTemplate(template(event.getMessage()), () -> emit(event));
      } catch (RuntimeException e) {
        // never break the app's logging
      }
    }

    private void emit(LogEvent event) {
      if (Context.current() != Context.root()) {
        upstream.append(event);
        return;
      }
      try (Scope s = Context.root().with(NOT_ROOT, Boolean.TRUE).makeCurrent()) {
        upstream.append(event);
      }
    }
  }

  /** Puts the appender on each new configuration's root logger. */
  static final class Keeper implements PropertyChangeListener {
    private final LoggerContext ctx;
    private final SbAppender appender;
    private volatile boolean closed;

    Keeper(LoggerContext ctx, SbAppender appender) {
      this.ctx = ctx;
      this.appender = appender;
    }

    @Override
    public void propertyChange(PropertyChangeEvent evt) {
      if (closed || !LoggerContext.PROPERTY_CONFIG.equals(evt.getPropertyName())) {
        return;
      }
      try {
        // updateLoggers fires this event again; the second time the
        // appender is already there, so it stops.
        if (evt.getNewValue() instanceof Configuration && addTo((Configuration) evt.getNewValue(), appender)) {
          ctx.updateLoggers();
        }
      } catch (RuntimeException e) {
        // a reconfiguration never fails the app
      }
    }
  }

  private static final class Handle implements ApmSeam.Handle {
    private final LoggerContext ctx;
    private final SbAppender appender;
    private final Keeper keeper;

    Handle(LoggerContext ctx, SbAppender appender, Keeper keeper) {
      this.ctx = ctx;
      this.appender = appender;
      this.keeper = keeper;
    }

    @Override
    public List<String> names() {
      return List.of(Bridges.LOG4J2);
    }

    @Override
    public boolean flush(Duration timeout) {
      return true;
    }

    @Override
    public void close(Duration timeout) {
      keeper.closed = true;
      ctx.removePropertyChangeListener(keeper);
      ctx.getConfiguration().getRootLogger().removeAppender(APPENDER_NAME);
      ctx.updateLoggers();
      appender.stop();
    }
  }
}
