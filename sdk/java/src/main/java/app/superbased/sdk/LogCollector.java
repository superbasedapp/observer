package app.superbased.sdk;

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.context.Context;
import io.opentelemetry.exporter.internal.otlp.logs.LogsRequestMarshaler;
import io.opentelemetry.sdk.common.CompletableResultCode;
import io.opentelemetry.sdk.logs.LogRecordProcessor;
import io.opentelemetry.sdk.logs.ReadWriteLogRecord;
import io.opentelemetry.sdk.logs.SdkLoggerProvider;
import io.opentelemetry.sdk.logs.data.LogRecordData;
import io.opentelemetry.sdk.resources.Resource;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;

/**
 * One running log collector: the gate every record passes (self-loop guard,
 * mode and floor, pause, duplicate check, rate cap, shaping), the bounded
 * queue, the export worker and the drop summary (sdk/contract
 * collector-cases.json). Records reach it from the JUL handler, the
 * uncaught-exception hook and, through {@link #loggerProvider()}, the
 * add-on's Logback and Log4j2 appenders. It sends only to the organization's
 * gateway ({@code <gateway>/v1/logs}).
 */
final class LogCollector {
  static final int MAX_QUEUE = 2048;
  static final int MAX_BATCH = 512;
  static final long SCHEDULE_DELAY_MS = 5_000;
  static final String LOGS_QUOTA_CODE = "planea_logs_quota_exceeded";
  static final long DEFAULT_PAUSE_MS = 3_600_000;
  static final String LOGS_PATH = "/v1/logs";

  static final String ON = "on";
  static final String PAUSED = "paused";
  static final String SIGNAL_REFUSED = "signal_refused";

  /** What the gate did with one record. */
  enum Outcome {
    SELF,
    SKIP,
    INACTIVE,
    PAUSED,
    DUPLICATE,
    RATE_CAP,
    QUEUE_FULL,
    QUEUED
  }

  /** Where batches go. */
  interface Sink {
    /**
     * Send one OTLP/HTTP protobuf body.
     *
     * @throws IOException when no answer came
     */
    Http.Raw send(byte[] body) throws IOException, InterruptedException;
  }

  /** Pause between retries of a failed export (tests set 0). */
  static volatile long retryBackoffMs = 1_000;

  static final int MAX_ATTEMPTS = 3;

  /** Every batch, before it is sent (tests read the records here). */
  static volatile java.util.function.Consumer<List<LogRecordData>> tap;

  private static final AtomicInteger WORKERS = new AtomicInteger();

  final CollectorSettings cs;
  final LogShape.Rules rules;
  final Resource resource;
  private final LogRules.Volume volume;
  private final LongSupplier clock;
  private final LongSupplier wall;
  private final Sink sink;
  private final ArrayBlockingQueue<LogRecordData> queue = new ArrayBlockingQueue<>(MAX_QUEUE);
  private final Object stateLock = new Object();
  private volatile String state = ON;
  private volatile long pausedUntilMs;
  private final AtomicBoolean kicked = new AtomicBoolean();
  private final AtomicBoolean closed = new AtomicBoolean();
  private final Object sendLock = new Object();
  private ScheduledExecutorService worker;
  private SdkLoggerProvider provider;

  /**
   * A collector. {@code sink} null: nothing is sent (the contract runner
   * drives the gate); {@code clock} is milliseconds since the collector
   * started, {@code wall} epoch milliseconds.
   */
  LogCollector(
      CollectorSettings cs,
      LogShape.Rules rules,
      Resource resource,
      Sink sink,
      LongSupplier clock,
      LongSupplier wall) {
    this.cs = cs;
    this.rules = rules;
    this.resource = resource;
    this.sink = sink;
    this.volume = new LogRules.Volume(cs.logRate);
    if (clock == null) {
      long start = System.nanoTime();
      this.clock = () -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    } else {
      this.clock = clock;
    }
    this.wall = wall == null ? System::currentTimeMillis : wall;
  }

  /** Start the export worker and the drop summary timer. */
  void start() {
    ScheduledThreadPoolExecutor w =
        new ScheduledThreadPoolExecutor(
            1,
            r -> {
              Thread t = new Thread(r, Export.EXPORT_THREAD_PREFIX + "logs-" + WORKERS.incrementAndGet());
              t.setDaemon(true);
              return t;
            });
    w.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
    w.setContinueExistingPeriodicTasksAfterShutdownPolicy(false);
    w.scheduleWithFixedDelay(this::exportQueued, SCHEDULE_DELAY_MS, SCHEDULE_DELAY_MS, TimeUnit.MILLISECONDS);
    w.scheduleAtFixedRate(this::summaryTick, LogRules.SUMMARY_INTERVAL_MS, LogRules.SUMMARY_INTERVAL_MS, TimeUnit.MILLISECONDS);
    worker = w;
  }

  // --- state ----------------------------------------------------------------------------------

  /** on, paused or signal_refused (a pause past its end reads as on). */
  String state() {
    synchronized (stateLock) {
      if (PAUSED.equals(state) && clock.getAsLong() >= pausedUntilMs) {
        state = ON;
      }
      return state;
    }
  }

  /** The collector stops for the life of the process (whoami or a 403). */
  void refuse() {
    synchronized (stateLock) {
      state = SIGNAL_REFUSED;
    }
    queue.clear();
  }

  /** Logs pause for {@code ms}; true when this starts a pause (not one already running). */
  boolean pause(long ms) {
    synchronized (stateLock) {
      boolean fresh = !PAUSED.equals(state());
      if (SIGNAL_REFUSED.equals(state)) {
        return false;
      }
      state = PAUSED;
      pausedUntilMs = Math.max(pausedUntilMs, clock.getAsLong() + ms);
      return fresh;
    }
  }

  long pausedUntilEpochMs() {
    return wall.getAsLong() + Math.max(0, pausedUntilMs - clock.getAsLong());
  }

  // --- the gate -------------------------------------------------------------------------------

  private static boolean sampled(SpanContext sc) {
    return sc != null && sc.isValid() && sc.isSampled();
  }

  /** Whether a record of {@code severity} in the current context would pass mode and floor. */
  boolean wants(int severity, SpanContext sc) {
    String st = state();
    return !SIGNAL_REFUSED.equals(st) && LogRules.selected(cs.logs, cs.logFloor, severity, sampled(sc));
  }

  /** A record dropped by the self-loop guard before it reached the gate. */
  void countSelf() {
    Collectors.STATS.self.incrementAndGet();
  }

  /** One record, now. */
  Outcome offer(LogShape.In in) {
    return offer(in, clock.getAsLong());
  }

  /** One record at {@code t} ms since start. */
  Outcome offer(LogShape.In in, long t) {
    if (closed.get()) {
      return Outcome.INACTIVE;
    }
    if (LogRules.inExport() || (!in.uncaught && LogRules.selfLogger(in.scope))) {
      countSelf();
      return Outcome.SELF;
    }
    if (!in.uncaught && !LogRules.selected(cs.logs, cs.logFloor, in.severity, sampled(in.spanContext))) {
      return Outcome.SKIP;
    }
    String st = state();
    if (SIGNAL_REFUSED.equals(st)) {
      return Outcome.INACTIVE;
    }
    if (PAUSED.equals(st)) {
      volume.paused();
      Collectors.STATS.paused.incrementAndGet();
      return Outcome.PAUSED;
    }
    String template = in.uncaught ? String.valueOf(in.exceptionType()) : in.template();
    String traceId = sampled(in.spanContext) ? in.spanContext.getTraceId() : null;
    LogRules.Verdict v = volume.offer(t, LogRules.dedupKey(in.scope, in.severity, template, traceId), !in.uncaught, in.severity);
    if (v == LogRules.Verdict.DUPLICATE) {
      Collectors.STATS.duplicate.incrementAndGet();
      return Outcome.DUPLICATE;
    }
    if (v == LogRules.Verdict.RATE_CAP) {
      Collectors.STATS.rateCap.incrementAndGet();
      return Outcome.RATE_CAP;
    }
    if (in.bodySupplier != null && in.body == null) {
      in.body = in.bodySupplier.get();
    }
    if (in.codeSupplier != null) {
      in.code = in.codeSupplier.get();
    }
    LogRecordData rec = LogShape.shape(in, rules, resource);
    if (!queue.offer(rec)) {
      volume.queueFull();
      Collectors.STATS.queueFull.incrementAndGet();
      return Outcome.QUEUE_FULL;
    }
    if (queue.size() >= MAX_BATCH) {
      kick();
    }
    return Outcome.QUEUED;
  }

  /** An uncaught exception on this thread now (scope superbased.uncaught, ERROR). */
  Outcome offerUncaught(Throwable e) {
    LogShape.In in = new LogShape.In();
    in.uncaught = true;
    in.scope = LogRules.UNCAUGHT_SCOPE;
    in.severity = CollectorSettings.SEV_ERROR;
    in.severityText = "ERROR";
    in.thrown = e;
    in.spanContext = Span.current().getSpanContext();
    long now = nowNanos();
    in.timestampNanos = now;
    in.observedNanos = now;
    return offer(in);
  }

  long nowNanos() {
    return TimeUnit.MILLISECONDS.toNanos(wall.getAsLong());
  }

  /** The records waiting (tests). */
  List<LogRecordData> queued() {
    return new ArrayList<>(queue);
  }

  // --- the drop summary -----------------------------------------------------------------------

  /**
   * A summary tick: when anything was dropped since the last one, the summary
   * record (queued to send), else null. Nothing is drained while logs are
   * paused or refused: the counts carry to the next tick.
   */
  LogRecordData summaryTick() {
    if (!ON.equals(state())) {
      return null;
    }
    LogRules.Pending p = volume.drainPending();
    if (p == null) {
      return null;
    }
    LogRecordData rec = LogShape.summary(p, cs.logRate, resource, nowNanos());
    if (sink != null && worker != null) {
      sendBatch(List.of(rec));
    } else {
      summaries.add(rec);
    }
    return rec;
  }

  /** Summaries made with no worker (tests). */
  final List<LogRecordData> summaries = java.util.Collections.synchronizedList(new ArrayList<>());

  // --- export ---------------------------------------------------------------------------------

  private void kick() {
    ScheduledExecutorService w = worker;
    if (w != null && kicked.compareAndSet(false, true)) {
      try {
        w.execute(
            () -> {
              kicked.set(false);
              exportQueued();
            });
      } catch (RuntimeException e) {
        kicked.set(false);
      }
    }
  }

  /** Send everything waiting, in batches of 512 (on the worker). */
  void exportQueued() {
    while (!queue.isEmpty() && ON.equals(state())) {
      List<LogRecordData> batch = new ArrayList<>(MAX_BATCH);
      queue.drainTo(batch, MAX_BATCH);
      if (batch.isEmpty()) {
        return;
      }
      sendBatch(batch);
    }
  }

  private void sendBatch(List<LogRecordData> batch) {
    if (sink == null) {
      return;
    }
    synchronized (sendLock) {
      java.util.function.Consumer<List<LogRecordData>> t = tap;
      if (t != null) {
        t.accept(batch);
      }
      byte[] body;
      try {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        LogsRequestMarshaler.create(batch).writeBinaryTo(out);
        body = out.toByteArray();
      } catch (IOException | RuntimeException e) {
        Collectors.STATS.logsFailedExports.incrementAndGet();
        Export.STATS.noteError("log export: " + e);
        return;
      }
      Export.markedExport(() -> sendWithRetry(body, batch.size()));
    }
  }

  private void sendWithRetry(byte[] body, int n) {
    for (int attempt = 1; ; attempt++) {
      Http.Raw raw;
      String error;
      try {
        raw = sink.send(body);
        error = "";
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        Collectors.STATS.logsFailedExports.incrementAndGet();
        return;
      } catch (IOException | RuntimeException e) {
        raw = null;
        error = e.toString();
      }
      if (raw != null && raw.status >= 200 && raw.status < 300) {
        Collectors.STATS.logsExported.addAndGet(n);
        return;
      }
      if (raw != null && handleRefusal(raw)) {
        Collectors.STATS.logsFailedExports.incrementAndGet();
        return;
      }
      boolean retryable = raw == null || raw.status == 429 || raw.status == 502 || raw.status == 503 || raw.status == 504;
      if (!retryable || attempt >= MAX_ATTEMPTS || closed.get() || !ON.equals(state())) {
        Collectors.STATS.logsFailedExports.incrementAndGet();
        Export.STATS.noteError("log export: " + (raw == null ? error : "HTTP " + raw.status));
        return;
      }
      long pause = retryBackoffMs * attempt;
      if (pause > 0) {
        try {
          Thread.sleep(pause);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          Collectors.STATS.logsFailedExports.incrementAndGet();
          return;
        }
      }
    }
  }

  /**
   * A refusal (section export_refusals): the logs quota pauses logs, a plan
   * refusal is noted as for traces, a 403 refuses the signal. True when
   * {@code raw} was one.
   */
  boolean handleRefusal(Http.Raw raw) {
    Object parsed = null;
    if (raw.body != null && raw.body.length > 0) {
      try {
        parsed = Json.parse(new String(raw.body, StandardCharsets.UTF_8));
      } catch (IllegalArgumentException e) {
        parsed = null;
      }
    }
    Map<?, ?> obj = parsed instanceof Map ? (Map<?, ?>) parsed : null;
    String code = obj != null && obj.get("error") instanceof String ? (String) obj.get("error") : "";
    if (raw.status == 429 && LOGS_QUOTA_CODE.equals(code)) {
      long ms = pauseMs(raw.headers, obj, wall.getAsLong());
      if (pause(ms)) {
        Collectors.warnLine(
            "logs paused until "
                + Instant.ofEpochMilli(pausedUntilEpochMs())
                + ": this organization's logs have used their share of its AI Apps allowance (traces keep flowing; logs resume then)");
      }
      return true;
    }
    if (raw.status == 403 || raw.status == 429) {
      PlanRefusalException r = PlanRefusalException.parse(raw.status, parsed, raw.headers);
      if (r != null) {
        PlanRefusalException.note(r, "log export");
        return true;
      }
    }
    if (raw.status == 403) {
      refuse();
      Collectors.refusedWarning("logs", "the gateway refused logs (HTTP 403)");
      return true;
    }
    return false;
  }

  /** How long a logs-quota pause lasts: Retry-After, else quota.resets_at, else one hour. */
  static long pauseMs(Map<String, String> headers, Map<?, ?> body, long nowEpochMs) {
    String ra = headers == null ? null : headers.get("retry-after");
    if (ra != null) {
      String v = ra.strip();
      if (v.matches("[0-9]{1,9}")) {
        return Long.parseLong(v) * 1000L;
      }
      try {
        long at = java.time.ZonedDateTime.parse(v, java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli();
        if (at > nowEpochMs) {
          return at - nowEpochMs;
        }
      } catch (DateTimeParseException e) {
        // fall through to the body
      }
    }
    Object q = body == null ? null : body.get("quota");
    if (q instanceof Map && ((Map<?, ?>) q).get("resets_at") instanceof String) {
      try {
        long at = Instant.parse((String) ((Map<?, ?>) q).get("resets_at")).toEpochMilli();
        if (at > nowEpochMs) {
          return at - nowEpochMs;
        }
      } catch (DateTimeParseException e) {
        // fall through to the default
      }
    }
    return DEFAULT_PAUSE_MS;
  }

  // --- flush and shutdown ---------------------------------------------------------------------

  /** Send what waits, bounded by {@code timeout}. True when done in time. */
  boolean flush(Duration timeout) {
    ScheduledExecutorService w = worker;
    if (w == null || w.isShutdown()) {
      return queue.isEmpty();
    }
    if (Export.inSdkExport() && Thread.currentThread().getName().startsWith(Export.EXPORT_THREAD_PREFIX + "logs-")) {
      return false; // the worker itself: never wait on our own queue
    }
    try {
      Future<?> f = w.submit(this::exportQueued);
      f.get(Math.max(1, timeout.toMillis()), TimeUnit.MILLISECONDS);
      return true;
    } catch (TimeoutException e) {
      return false;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return false;
    } catch (Exception e) {
      return false;
    }
  }

  /**
   * Stop: one more drop summary when counts are pending, send what waits,
   * bounded by {@code timeout}, then stop the worker. Records left while
   * paused are counted paused.
   */
  boolean shutdown(Duration timeout) {
    if (!closed.compareAndSet(false, true)) {
      return true;
    }
    SdkLoggerProvider p;
    synchronized (this) {
      p = provider;
      provider = null;
    }
    if (p != null) {
      p.shutdown();
    }
    ScheduledExecutorService w = worker;
    boolean ok = true;
    if (w != null) {
      try {
        Future<?> f =
            w.submit(
                () -> {
                  if (!ON.equals(state())) {
                    int left = queue.size();
                    queue.clear();
                    if (PAUSED.equals(state()) && left > 0) {
                      Collectors.STATS.paused.addAndGet(left);
                    }
                    return;
                  }
                  exportQueued();
                  summaryTick();
                });
        f.get(Math.max(1, timeout.toMillis()), TimeUnit.MILLISECONDS);
      } catch (TimeoutException e) {
        ok = false;
        Export.noteTimeout("log shutdown", timeout);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        ok = false;
      } catch (Exception e) {
        ok = false;
      } finally {
        w.shutdownNow();
      }
    }
    return ok;
  }

  // --- the bridge for upstream appenders ------------------------------------------------------

  /** Set while the add-on's appender hands one event over (the duplicate check's template). */
  static final ThreadLocal<String> TEMPLATE = new ThreadLocal<>();

  /**
   * The logger provider the add-on's Logback and Log4j2 appenders emit to:
   * every record goes through this collector's gate.
   */
  synchronized SdkLoggerProvider loggerProvider() {
    if (provider == null && !closed.get()) {
      provider = SdkLoggerProvider.builder().setResource(resource).addLogRecordProcessor(new Bridge()).build();
    }
    return provider;
  }

  /** Turns an upstream bridge's record into the gate's input. */
  private final class Bridge implements LogRecordProcessor {
    @Override
    public void onEmit(Context context, ReadWriteLogRecord rec) {
      try {
        LogRecordData d = rec.toLogRecordData();
        LogShape.In in = new LogShape.In();
        in.scope = d.getInstrumentationScopeInfo().getName();
        in.severity = d.getSeverity().getSeverityNumber();
        in.severityText = d.getSeverityText() == null ? "" : d.getSeverityText();
        io.opentelemetry.api.common.Value<?> bv = d.getBodyValue();
        in.body = bv == null ? null : bv.asString();
        String tpl = TEMPLATE.get();
        in.template = tpl != null ? tpl : in.body;
        in.spanContext = d.getSpanContext();
        in.timestampNanos = d.getTimestampEpochNanos() != 0 ? d.getTimestampEpochNanos() : d.getObservedTimestampEpochNanos();
        in.observedNanos = d.getObservedTimestampEpochNanos();
        LogShape.splitAttributes(d.getAttributes(), in);
        offer(in);
      } catch (RuntimeException e) {
        Export.STATS.noteError("log bridge: " + e);
      }
    }

    @Override
    public CompletableResultCode forceFlush() {
      return CompletableResultCode.ofSuccess();
    }
  }

  /** The real sink: one POST to {@code url} with {@code headers}. */
  static Sink httpSink(String url, Map<String, String> headers, Duration timeout) {
    Map<String, String> h = new LinkedHashMap<>(headers);
    h.put("Content-Type", "application/x-protobuf");
    h.put("User-Agent", Http.USER_AGENT);
    boolean loopback = Http.isLoopbackUrl(url);
    return body -> Http.send(new Http.Call("POST", url, h, body, timeout, loopback));
  }
}
