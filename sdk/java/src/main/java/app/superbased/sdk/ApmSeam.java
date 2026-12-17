package app.superbased.sdk;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.sdk.metrics.export.MetricExporter;
import io.opentelemetry.sdk.resources.Resource;
import java.time.Duration;
import java.util.List;

/**
 * The seam between the core SDK and its add-on,
 * {@code app.superbased:superbased-sdk-apm}. Internal: not a public API, and
 * it may change in any release. The core never links the add-on: it loads
 * {@code app.superbased.sdk.apm.Apm} by name and talks to it through
 * {@link Addon}.
 */
public final class ApmSeam {
  /** The add-on's entry class, loaded by name. */
  public static final String ADDON_CLASS = "app.superbased.sdk.apm.Apm";

  /** The one note when a collector needs the add-on and it is missing. */
  public static final String INSTALL = "add app.superbased:superbased-sdk-apm to your build";

  private ApmSeam() {}

  /** What the add-on offers. Its class has a public no-argument constructor. */
  public interface Addon {
    /**
     * Start the curated runtime metrics: one export to {@code exporter}
     * every {@code interval}, with cumulative temporality.
     */
    Handle startMetrics(Resource resource, Duration interval, MetricExporter exporter);

    /**
     * Attach the Logback and Log4j2 appenders that are on the class path.
     * The handle's {@link Handle#names()} lists what was attached.
     */
    Handle startLogBridges(LogBridge bridge);
  }

  /** Something the add-on started. */
  public interface Handle {
    /** What runs (for diagnostics): metric or bridge names. */
    List<String> names();

    /** Export what waits, bounded by {@code timeout}. */
    boolean flush(Duration timeout);

    /** Stop, bounded by {@code timeout}. */
    void close(Duration timeout);
  }

  /** The log collector as an appender sees it. */
  public interface LogBridge {
    /** The OpenTelemetry whose logs bridge feeds the collector (never the global one). */
    OpenTelemetry openTelemetry();

    /**
     * Whether a record from {@code loggerName} at {@code severityNumber}, in
     * the current context, would be selected. False, and counted as
     * {@code self}, for the SDK's own and OpenTelemetry's loggers and for
     * anything logged on an export thread.
     */
    boolean wants(String loggerName, int severityNumber);

    /** Run {@code emit} with {@code template} as the duplicate check's template. */
    void withTemplate(String template, Runnable emit);

    /** Whether extra fields (MDC, context data) are sent. */
    boolean logAttributes();
  }
}
