package app.superbased.sdk;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;

/**
 * The log collector's decisions, with no I/O: the self-loop guard, mode and
 * floor selection, the duplicate check and the rate cap (sdk/contract
 * collector-cases.json sections self_loop_guard, log_modes, dedup, rate_cap
 * and drop_summary). Time is a number of milliseconds since the collector
 * started, passed in, so the contract runner drives it.
 */
final class LogRules {
  /** A token is a minute of rate: 60000 units. */
  static final long UNITS_PER_TOKEN = 60_000;
  /** The reserve kept for ERROR and above is a fifth of the burst. */
  static final int RESERVE_DIVISOR = 5;

  static final long WINDOW_MS = 60_000;
  static final int MAX_KEYS = 1024;
  static final long SUMMARY_INTERVAL_MS = 60_000;

  /** Loggers whose records are the SDK's own or its exporter's (equal, or a prefix followed by '.'). */
  static final List<String> SELF_LOGGER_PREFIXES = List.of("app.superbased.sdk", "io.opentelemetry");

  static final String SUMMARY_SCOPE = "superbased";
  static final String UNCAUGHT_SCOPE = "superbased.uncaught";

  private LogRules() {}

  /** Whether {@code logger} is one of the SDK's own loggers or the exporter's. */
  static boolean selfLogger(String logger) {
    if (logger == null) {
      return false;
    }
    for (String p : SELF_LOGGER_PREFIXES) {
      if (logger.equals(p) || logger.startsWith(p + ".")) {
        return true;
      }
    }
    return false;
  }

  /** Whether this thread is one the SDK exports on (the export-context rule). */
  static boolean inExport() {
    return Export.inSdkExport();
  }

  /**
   * Whether a record of {@code severity} is selected in {@code mode} with
   * {@code floor}. A severity of 0 (unspecified) reads as INFO.
   * {@code sampledSpan}: a sampled span is active in the record's context.
   */
  static boolean selected(String mode, int floor, int severity, boolean sampledSpan) {
    int sev = severity == 0 ? CollectorSettings.SEV_INFO : severity;
    int errorFloor = Math.max(CollectorSettings.SEV_ERROR, floor);
    switch (mode) {
      case CollectorSettings.ERRORS:
        return sev >= errorFloor;
      case CollectorSettings.TRACE:
        return (sampledSpan && sev >= floor) || sev >= errorFloor;
      case CollectorSettings.ALL:
        return sev >= floor;
      default:
        return false;
    }
  }

  /**
   * The duplicate check's key: scope (logger) name, severity number and
   * template, and the trace id when the record is written while a sampled
   * span is active, so the same line is kept once per trace (ruling L-495,
   * 7). Outside a trace, or in an unsampled one, {@code traceId} is null.
   */
  static String dedupKey(String scope, int severity, String template, String traceId) {
    String key = (scope == null ? "" : scope) + '\u001f' + severity + '\u001f' + (template == null ? "" : template);
    return traceId == null || traceId.isEmpty() ? key : key + '\u001f' + traceId;
  }

  /** What {@link Volume#offer} decided. */
  enum Verdict {
    KEEP,
    DUPLICATE,
    RATE_CAP
  }

  /** The counts dropped since the last summary, by reason. */
  static final class Pending {
    long rateCap;
    long duplicate;
    long queueFull;
    long paused;

    long total() {
      return rateCap + duplicate + queueFull + paused;
    }

    Pending copy() {
      Pending p = new Pending();
      p.rateCap = rateCap;
      p.duplicate = duplicate;
      p.queueFull = queueFull;
      p.paused = paused;
      return p;
    }
  }

  /**
   * The duplicate check and the rate cap, in that order. A record that
   * opens (or reopens) a window keeps its window even when the rate cap then
   * drops it. At most {@link #MAX_KEYS} windows are tracked: a new key past
   * that forgets the window that started first (ties: the smaller key).
   */
  /**
   * The tokens kept for ERROR and above (contract rate_cap): a fifth of the
   * burst (2 x rate), rounded down, raised to 1 when the burst has room for
   * it.
   */
  static long reserveTokens(int logRate) {
    long burst = 2L * logRate;
    if (burst < 2) {
      return 0;
    }
    return Math.max(1, burst / RESERVE_DIVISOR);
  }

  static final class Volume {
    private final long rate;
    private final long capacity;
    private final long reserve;
    private long units;
    private long last;
    // Insertion order is start order: a reopened window moves to the end, so
    // past MAX_KEYS the first entry is the window that started first and, of
    // windows that started in the same millisecond, the one opened first.
    private final LinkedHashMap<String, Long> windows = new LinkedHashMap<>();
    private final Pending pending = new Pending();
    private long kept;
    private long duplicates;
    private long rateCapped;

    Volume(int logRate) {
      this.rate = logRate;
      this.capacity = 2L * logRate * UNITS_PER_TOKEN;
      this.reserve = reserveTokens(logRate) * UNITS_PER_TOKEN;
      this.units = capacity;
      this.last = 0;
    }

    /**
     * One selected record of {@code severity} at {@code t} ms. {@code
     * takesToken} false: an uncaught exception (it passes the duplicate check
     * only). A record below ERROR never takes the bucket under the reserve;
     * ERROR and above may spend it.
     */
    synchronized Verdict offer(long t, String key, boolean takesToken, int severity) {
      Long start = windows.get(key);
      if (start != null && t - start < WINDOW_MS) {
        duplicates++;
        pending.duplicate++;
        return Verdict.DUPLICATE;
      }
      if (start != null) {
        windows.remove(key);
      } else if (windows.size() >= MAX_KEYS) {
        Iterator<String> oldest = windows.keySet().iterator();
        oldest.next();
        oldest.remove();
      }
      windows.put(key, t);
      if (!takesToken) {
        kept++;
        return Verdict.KEEP;
      }
      units = Math.min(capacity, units + Math.max(0, t - last) * rate);
      last = Math.max(last, t);
      long need = severity >= CollectorSettings.SEV_ERROR ? UNITS_PER_TOKEN : reserve + UNITS_PER_TOKEN;
      if (units >= need) {
        units -= UNITS_PER_TOKEN;
        kept++;
        return Verdict.KEEP;
      }
      rateCapped++;
      pending.rateCap++;
      return Verdict.RATE_CAP;
    }

    /** A record dropped because the queue was full. */
    synchronized void queueFull() {
      pending.queueFull++;
    }

    /** A selected record dropped while logs are paused. */
    synchronized void paused() {
      pending.paused++;
    }

    /** The pending counts, reset; null when nothing was dropped. */
    synchronized Pending drainPending() {
      if (pending.total() == 0) {
        return null;
      }
      Pending out = pending.copy();
      pending.rateCap = 0;
      pending.duplicate = 0;
      pending.queueFull = 0;
      pending.paused = 0;
      return out;
    }

    synchronized long kept() {
      return kept;
    }

    synchronized long duplicates() {
      return duplicates;
    }

    synchronized long rateCapped() {
      return rateCapped;
    }
  }

  /**
   * The drop summary's body (section drop_summary): the total, then a
   * sentence for each reason that dropped something, in this order, saying
   * what to do.
   */
  static String summaryBody(Pending p, long logRate) {
    StringBuilder b = new StringBuilder("superbased: ").append(p.total()).append(" log records dropped in the last 60 s.");
    if (p.rateCap > 0) {
      b.append(" Over the rate cap of ").append(logRate).append(" a minute: ").append(p.rateCap).append(" (raise SUPERBASED_LOG_RATE to keep more).");
    }
    if (p.duplicate > 0) {
      b.append(" Repeats of a line already sent: ")
          .append(p.duplicate)
          .append(" (a line is kept once a minute, or once per trace inside a sampled trace).");
    }
    if (p.queueFull > 0) {
      b.append(" Send queue full: ").append(p.queueFull).append(" (the gateway answered too slowly or not at all).");
    }
    if (p.paused > 0) {
      b.append(" Logs paused by the plan's logs cap: ").append(p.paused).append(" (they resume when the cap resets).");
    }
    return b.toString();
  }
}
