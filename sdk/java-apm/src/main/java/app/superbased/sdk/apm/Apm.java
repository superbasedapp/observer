package app.superbased.sdk.apm;

import app.superbased.sdk.ApmSeam;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.metrics.MeterProvider;
import io.opentelemetry.api.trace.TracerProvider;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.instrumentation.runtimemetrics.java17.RuntimeMetrics;
import io.opentelemetry.sdk.metrics.Aggregation;
import io.opentelemetry.sdk.metrics.InstrumentSelector;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.SdkMeterProviderBuilder;
import io.opentelemetry.sdk.metrics.View;
import io.opentelemetry.sdk.metrics.export.MetricExporter;
import io.opentelemetry.sdk.metrics.export.PeriodicMetricReader;
import io.opentelemetry.sdk.resources.Resource;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * The add-on's entry point. The core SDK loads this class by name and calls
 * it through {@link ApmSeam.Addon}; an app never calls it.
 *
 * <p>Runtime metrics: the JVM metrics of {@code
 * opentelemetry-runtime-telemetry-java17}, read from JMX (JFR stays off), on
 * the app's own meter provider, never the global one. A view drops every
 * metric but the six in {@link #METRICS}.
 *
 * <p>Logs: the Logback and Log4j2 appenders, each attached to its root
 * logger only when that library is the one in use.
 */
public final class Apm implements ApmSeam.Addon {
  /**
   * The metrics the add-on exports, and nothing else (collector-cases.json,
   * {@code runtime_metrics.emits.java}).
   */
  public static final List<String> METRICS =
      List.of(
          "jvm.cpu.time",
          "jvm.cpu.recent_utilization",
          "jvm.memory.used",
          "jvm.memory.limit",
          "jvm.gc.duration",
          "jvm.thread.count");

  /** Loaded by the core with this constructor. */
  public Apm() {}

  @Override
  public ApmSeam.Handle startMetrics(Resource resource, Duration interval, MetricExporter exporter) {
    PeriodicMetricReader reader = PeriodicMetricReader.builder(exporter).setInterval(interval).build();
    SdkMeterProviderBuilder b = SdkMeterProvider.builder().setResource(resource).registerMetricReader(reader);
    // A view per kept metric; every other instrument matches only the drop view.
    b.registerView(InstrumentSelector.builder().setName("*").build(), View.builder().setAggregation(Aggregation.drop()).build());
    for (String name : METRICS) {
      b.registerView(InstrumentSelector.builder().setName(name).build(), View.builder().build());
    }
    SdkMeterProvider provider = b.build();
    RuntimeMetrics runtime;
    try {
      runtime = RuntimeMetrics.builder(meterOnly(provider)).disableAllFeatures().build();
    } catch (RuntimeException | LinkageError e) {
      provider.shutdown().join(1, TimeUnit.SECONDS);
      throw e;
    }
    return new MetricsHandle(provider, runtime);
  }

  @Override
  public ApmSeam.Handle startLogBridges(ApmSeam.LogBridge bridge) {
    List<ApmSeam.Handle> started = new ArrayList<>();
    if (Bridges.logbackInUse()) {
      started.add(LogbackBridge.attach(bridge));
    }
    if (Bridges.log4j2InUse()) {
      started.add(Log4j2Bridge.attach(bridge));
    }
    return new Bridges(started);
  }

  /** An OpenTelemetry that offers only {@code provider} (traces and propagation are no-ops). */
  static OpenTelemetry meterOnly(MeterProvider provider) {
    return new OpenTelemetry() {
      @Override
      public TracerProvider getTracerProvider() {
        return TracerProvider.noop();
      }

      @Override
      public MeterProvider getMeterProvider() {
        return provider;
      }

      @Override
      public ContextPropagators getPropagators() {
        return ContextPropagators.noop();
      }
    };
  }

  /** The runtime metrics that run: the JMX observers and their meter provider. */
  private static final class MetricsHandle implements ApmSeam.Handle {
    private final SdkMeterProvider provider;
    private final RuntimeMetrics runtime;

    MetricsHandle(SdkMeterProvider provider, RuntimeMetrics runtime) {
      this.provider = provider;
      this.runtime = runtime;
    }

    @Override
    public List<String> names() {
      return METRICS;
    }

    @Override
    public boolean flush(Duration timeout) {
      return provider.forceFlush().join(timeout.toMillis(), TimeUnit.MILLISECONDS).isSuccess();
    }

    @Override
    public void close(Duration timeout) {
      try {
        runtime.close();
      } finally {
        provider.shutdown().join(timeout.toMillis(), TimeUnit.MILLISECONDS);
      }
    }
  }
}
