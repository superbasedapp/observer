package app.superbased.sdk;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The collector options (logs, uncaught exceptions and runtime metrics),
 * resolved: the {@link InitOptions} value, else the {@code SUPERBASED_*}
 * variable, else the default (sdk/contract/collector-cases.json section
 * {@code options}). No {@code OTEL_*} variable is read for these.
 *
 * <p>An env value is trimmed and read case-insensitively; an empty one is
 * unset. An env value that does not parse or is out of range is ignored with
 * one warning naming the variable. An explicit argument that does not parse
 * or is out of range throws {@link IllegalArgumentException}.
 */
final class CollectorSettings {
  static final String OFF = "off";
  static final String ERRORS = "errors";
  static final String TRACE = "trace";
  static final String ALL = "all";
  static final String RUNTIME = "runtime";
  static final List<String> LOG_MODES = List.of(OFF, ERRORS, TRACE, ALL);
  static final List<String> METRICS_MODES = List.of(OFF, RUNTIME);

  /** Severity numbers (OpenTelemetry). */
  static final int SEV_INFO = 9;
  static final int SEV_WARN = 13;
  static final int SEV_ERROR = 17;

  /** The level names log_level accepts (an alias reads as its canonical number). */
  static final Map<String, Integer> LEVELS;

  /** Each mode's default floor (off has none). */
  static final Map<String, Integer> DEFAULT_FLOOR = Map.of(ERRORS, SEV_ERROR, TRACE, SEV_INFO, ALL, SEV_WARN);

  static {
    Map<String, Integer> m = new LinkedHashMap<>();
    m.put("TRACE", 1);
    m.put("DEBUG", 5);
    m.put("INFO", 9);
    m.put("WARN", 13);
    m.put("WARNING", 13);
    m.put("ERROR", 17);
    m.put("FATAL", 21);
    m.put("CRITICAL", 21);
    LEVELS = Collections.unmodifiableMap(m);
  }

  static final int DEFAULT_LOG_RATE = 100;
  static final int MIN_LOG_RATE = 1;
  static final int MAX_LOG_RATE = 10000;
  static final int DEFAULT_BODY_MAX = 4096;
  static final int MIN_BODY_MAX = 256;
  static final int MAX_BODY_MAX = 8000;
  static final long DEFAULT_INTERVAL_MS = 60_000;
  static final long MIN_INTERVAL_MS = 10_000;
  static final long MAX_INTERVAL_MS = 600_000;

  /** A runtime is serverless when one of these is set and not empty (section serverless). */
  static final List<String> SERVERLESS_MARKERS =
      List.of("AWS_LAMBDA_FUNCTION_NAME", "FUNCTIONS_WORKER_RUNTIME", "FUNCTION_TARGET", "VERCEL");

  final String logs;
  /** argument, env or default. */
  final String logsSource;
  /** The selection floor (a severity number); 0 when logs are off. */
  final int logFloor;
  final int logRate;
  final int logBurst;
  final int logBodyMaxChars;
  final boolean logAttributes;
  final String metrics;
  final String metricsSource;
  final long metricsIntervalMs;
  /** Whether one of the serverless markers is set. */
  final boolean serverless;
  /** One line per ignored or ineffective value; each env one starts with the variable's name. */
  final List<String> warnings;

  private CollectorSettings(
      String logs,
      String logsSource,
      int logFloor,
      int logRate,
      int logBodyMaxChars,
      boolean logAttributes,
      String metrics,
      String metricsSource,
      long metricsIntervalMs,
      boolean serverless,
      List<String> warnings) {
    this.logs = logs;
    this.logsSource = logsSource;
    this.logFloor = logFloor;
    this.logRate = logRate;
    this.logBurst = 2 * logRate;
    this.logBodyMaxChars = logBodyMaxChars;
    this.logAttributes = logAttributes;
    this.metrics = metrics;
    this.metricsSource = metricsSource;
    this.metricsIntervalMs = metricsIntervalMs;
    this.serverless = serverless;
    this.warnings = Collections.unmodifiableList(warnings);
  }

  /** Every option at its default (logs and metrics off). */
  static CollectorSettings defaults() {
    return resolve(Map.of(), InitOptions.defaults());
  }

  boolean logsOn() {
    return !OFF.equals(logs);
  }

  boolean metricsOn() {
    return RUNTIME.equals(metrics);
  }

  private static final Pattern DIGITS = Pattern.compile("[0-9]+");

  /** The env value trimmed, or null when unset or empty. */
  private static String envValue(Map<String, String> env, String name) {
    String raw = env.get(name);
    if (raw == null) {
      return null;
    }
    String v = raw.strip();
    return v.isEmpty() ? null : v;
  }

  /** A decimal-digits integer in [min, max], or null. */
  private static Long digits(String v, long min, long max) {
    if (v == null || !DIGITS.matcher(v).matches() || v.length() > 18) {
      return null;
    }
    long n = Long.parseLong(v);
    return n < min || n > max ? null : n;
  }

  private static String ignored(String name, String raw, String why) {
    return name + "='" + raw + "' " + why + "; ignored";
  }

  /**
   * Settings from {@code o} over {@code env}.
   *
   * @throws IllegalArgumentException when an explicit option does not parse
   *     or is out of range
   */
  static CollectorSettings resolve(Map<String, String> env, InitOptions o) {
    InitOptions opts = o == null ? InitOptions.defaults() : o;
    List<String> warnings = new ArrayList<>();

    // logs
    String logs = OFF;
    String logsSource = "default";
    if (opts.logs != null) {
      String v = opts.logs.strip().toLowerCase(Locale.ROOT);
      if (!LOG_MODES.contains(v)) {
        throw new IllegalArgumentException("logs must be one of " + LOG_MODES + ", got '" + opts.logs + "'");
      }
      logs = v;
      logsSource = "argument";
    } else {
      String v = envValue(env, "SUPERBASED_LOGS");
      if (v != null) {
        String low = v.toLowerCase(Locale.ROOT);
        if (LOG_MODES.contains(low)) {
          logs = low;
          logsSource = "env";
        } else {
          warnings.add(ignored("SUPERBASED_LOGS", v, "is not one of off, errors, trace, all"));
        }
      }
    }

    // log_level
    Integer level = null;
    String levelName = null;
    boolean levelFromEnv = false;
    if (opts.logLevel != null) {
      String v = opts.logLevel.strip().toUpperCase(Locale.ROOT);
      if (!LEVELS.containsKey(v)) {
        throw new IllegalArgumentException("logLevel must be one of " + LEVELS.keySet() + ", got '" + opts.logLevel + "'");
      }
      level = LEVELS.get(v);
      levelName = v;
    } else {
      String v = envValue(env, "SUPERBASED_LOG_LEVEL");
      if (v != null) {
        String up = v.toUpperCase(Locale.ROOT);
        if (LEVELS.containsKey(up)) {
          level = LEVELS.get(up);
          levelName = up;
          levelFromEnv = true;
        } else {
          warnings.add(ignored("SUPERBASED_LOG_LEVEL", v, "is not one of TRACE, DEBUG, INFO, WARN, ERROR, FATAL"));
        }
      }
    }
    int floor = 0;
    if (!OFF.equals(logs)) {
      floor = DEFAULT_FLOOR.get(logs);
      if (level != null) {
        if (ERRORS.equals(logs) && level < SEV_ERROR) {
          warnings.add(
              (levelFromEnv ? "SUPERBASED_LOG_LEVEL='" + levelName + "'" : "logLevel " + levelName)
                  + " has no effect in logs mode errors (the floor stays ERROR); use logs all to send lower levels");
        } else {
          floor = level;
        }
      }
    }

    // log_rate
    int rate = DEFAULT_LOG_RATE;
    if (opts.logRate != null) {
      if (opts.logRate < MIN_LOG_RATE || opts.logRate > MAX_LOG_RATE) {
        throw new IllegalArgumentException("logRate must be in " + MIN_LOG_RATE + ".." + MAX_LOG_RATE + ", got " + opts.logRate);
      }
      rate = opts.logRate;
    } else {
      String v = envValue(env, "SUPERBASED_LOG_RATE");
      if (v != null) {
        Long n = digits(v, MIN_LOG_RATE, MAX_LOG_RATE);
        if (n == null) {
          warnings.add(ignored("SUPERBASED_LOG_RATE", v, "is not a whole number in " + MIN_LOG_RATE + ".." + MAX_LOG_RATE));
        } else {
          rate = n.intValue();
        }
      }
    }

    // log_body_max_chars
    int bodyMax = DEFAULT_BODY_MAX;
    if (opts.logBodyMaxChars != null) {
      if (opts.logBodyMaxChars < MIN_BODY_MAX || opts.logBodyMaxChars > MAX_BODY_MAX) {
        throw new IllegalArgumentException(
            "logBodyMaxChars must be in " + MIN_BODY_MAX + ".." + MAX_BODY_MAX + ", got " + opts.logBodyMaxChars);
      }
      bodyMax = opts.logBodyMaxChars;
    } else {
      String v = envValue(env, "SUPERBASED_LOG_BODY_MAX_CHARS");
      if (v != null) {
        Long n = digits(v, MIN_BODY_MAX, MAX_BODY_MAX);
        if (n == null) {
          warnings.add(
              ignored("SUPERBASED_LOG_BODY_MAX_CHARS", v, "is not a whole number in " + MIN_BODY_MAX + ".." + MAX_BODY_MAX));
        } else {
          bodyMax = n.intValue();
        }
      }
    }

    // log_attributes: parsed as the SDK's other boolean variables
    boolean attrs =
        opts.logAttributes != null ? opts.logAttributes : Settings.envFlag(env, false, "SUPERBASED_LOG_ATTRIBUTES");

    // metrics
    String metrics = OFF;
    String metricsSource = "default";
    if (opts.metrics != null) {
      String v = opts.metrics.strip().toLowerCase(Locale.ROOT);
      if (!METRICS_MODES.contains(v)) {
        throw new IllegalArgumentException("metrics must be one of " + METRICS_MODES + ", got '" + opts.metrics + "'");
      }
      metrics = v;
      metricsSource = "argument";
    } else {
      String v = envValue(env, "SUPERBASED_METRICS");
      if (v != null) {
        String low = v.toLowerCase(Locale.ROOT);
        if (METRICS_MODES.contains(low)) {
          metrics = low;
          metricsSource = "env";
        } else {
          warnings.add(
              ignored(
                  "SUPERBASED_METRICS",
                  v,
                  "is not one of off, runtime (host metrics come from an OpenTelemetry Collector beside the app)"));
        }
      }
    }

    // metrics interval
    long interval = DEFAULT_INTERVAL_MS;
    if (opts.metricsInterval != null) {
      long ms;
      try {
        ms = opts.metricsInterval.toMillis();
      } catch (ArithmeticException e) {
        ms = Long.MAX_VALUE;
      }
      if (ms < MIN_INTERVAL_MS || ms > MAX_INTERVAL_MS || opts.metricsInterval.isNegative()) {
        throw new IllegalArgumentException(
            "metricsInterval must be 10 s to 10 minutes, got " + opts.metricsInterval);
      }
      interval = ms;
    } else {
      String v = envValue(env, "SUPERBASED_METRICS_INTERVAL_MS");
      if (v != null) {
        Long n = digits(v, MIN_INTERVAL_MS, MAX_INTERVAL_MS);
        if (n == null) {
          warnings.add(
              ignored(
                  "SUPERBASED_METRICS_INTERVAL_MS", v, "is not a whole number of milliseconds in " + MIN_INTERVAL_MS + ".." + MAX_INTERVAL_MS));
        } else {
          interval = n;
        }
      }
    }

    boolean serverless = false;
    for (String m : SERVERLESS_MARKERS) {
      if (envValue(env, m) != null) {
        serverless = true;
        break;
      }
    }
    return new CollectorSettings(
        logs, logsSource, floor, rate, bodyMax, attrs, metrics, metricsSource, interval, serverless, warnings);
  }

  /** The metrics interval as a Duration. */
  Duration metricsInterval() {
    return Duration.ofMillis(metricsIntervalMs);
  }
}
