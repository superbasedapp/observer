// The collector options (sdk/contract/collector-cases.json section options;
// docs/plans/plane-a-sdk-buildout/contracts/collectors.md). Pure: it reads
// the env map it is given and the explicit options, nothing else.
//
// The order, as for every SDK option: the explicit argument, then the
// SUPERBASED_* variable, then the default. No OTEL_* variable is read. An env
// value is trimmed and read case-insensitively; an empty one is unset. An env
// value that does not parse, or is out of range, is ignored with one warning
// naming the variable. An explicit value that does not parse is a programmer
// error: a RangeError.

/** The logs modes. */
export const LOG_MODES = ["off", "errors", "trace", "all"] as const;
export type LogMode = (typeof LOG_MODES)[number];

/** The metrics modes (host metrics are a sidecar's job, never the SDK's). */
export const METRICS_MODES = ["off", "runtime"] as const;
export type MetricsMode = (typeof METRICS_MODES)[number];

/** The level names log_level accepts, as OpenTelemetry severity numbers (an alias reads as its canonical name). */
export const LEVEL_NAMES: Readonly<Record<string, number>> = {
  TRACE: 1,
  DEBUG: 5,
  INFO: 9,
  WARN: 13,
  WARNING: 13,
  ERROR: 17,
  FATAL: 21,
  CRITICAL: 21,
};

/** The floor each mode uses when no log_level is set. */
export const DEFAULT_FLOORS: Readonly<Record<LogMode, number>> = { off: 0, errors: 17, trace: 9, all: 13 };

export const SEVERITY_ERROR = 17;

/** An integer option's bounds and default. */
interface IntRule {
  env: string;
  min: number;
  max: number;
  def: number;
}

const RATE: IntRule = { env: "SUPERBASED_LOG_RATE", min: 1, max: 10000, def: 100 };
const BODY: IntRule = { env: "SUPERBASED_LOG_BODY_MAX_CHARS", min: 256, max: 8000, def: 4096 };
const INTERVAL: IntRule = { env: "SUPERBASED_METRICS_INTERVAL_MS", min: 10000, max: 600000, def: 60000 };

const FALSE_WORDS = ["0", "false", "no", "off"];

/** The collector options init() takes (TypeScript names). */
export interface CollectorOptions {
  /** `off` (default), `errors`, `trace` or `all`. Env SUPERBASED_LOGS. */
  logs?: LogMode | string;
  /** Lowers or raises the mode's floor: TRACE, DEBUG, INFO, WARN, ERROR, FATAL. Env SUPERBASED_LOG_LEVEL. */
  logLevel?: string;
  /** Records per minute the rate cap keeps (1 to 10000, default 100; the burst is twice this). Env SUPERBASED_LOG_RATE. */
  logRate?: number;
  /** The body cap in code points (256 to 8000, default 4096). Env SUPERBASED_LOG_BODY_MAX_CHARS. */
  logBodyMaxChars?: number;
  /** Send the logger's extra fields (pino and winston fields) as attributes. Default false. Env SUPERBASED_LOG_ATTRIBUTES. */
  logAttributes?: boolean;
  /** Capture console.log, info, warn, error, debug and trace (needs @superbased/sdk-apm). Default false. Env SUPERBASED_LOG_CONSOLE. */
  logConsole?: boolean;
  /** `off` (default) or `runtime` (needs @superbased/sdk-apm). Env SUPERBASED_METRICS. */
  metrics?: MetricsMode | string;
  /** How often runtime metrics are exported, in ms (10000 to 600000, default 60000). Env SUPERBASED_METRICS_INTERVAL_MS. */
  metricsIntervalMs?: number;
}

/** The option names init() reads for the collectors. */
export const COLLECTOR_OPTION_NAMES = ["logs", "logLevel", "logRate", "logBodyMaxChars", "logAttributes", "logConsole", "metrics", "metricsIntervalMs"] as const;

/** Where a value came from. */
export type OptionSource = "argument" | "env" | "default";

/** The collector settings in force. */
export interface CollectorSettings {
  logs: LogMode;
  logsSource: OptionSource;
  /** The severity floor in force (0 when logs are off). */
  logFloor: number;
  logRate: number;
  /** Always 2 x logRate. */
  logBurst: number;
  logBodyMaxChars: number;
  logAttributes: boolean;
  logConsole: boolean;
  metrics: MetricsMode;
  metricsSource: OptionSource;
  metricsIntervalMs: number;
  /** One line per ignored or overridden value; each names the variable (or option). */
  warnings: string[];
  /** The variable or option each warning names, in order (for tests and diagnostics). */
  warningNames: string[];
}

type Env = Record<string, string | undefined>;

function envValue(env: Env, name: string): string | undefined {
  const raw = env[name];
  if (raw == null) return undefined;
  const v = raw.trim();
  return v === "" ? undefined : v;
}

function enumValue<T extends string>(values: readonly T[], raw: string): T | undefined {
  const v = raw.trim().toLowerCase();
  return (values as readonly string[]).includes(v) ? (v as T) : undefined;
}

function levelValue(raw: string): number | undefined {
  const v = raw.trim().toUpperCase();
  return Object.prototype.hasOwnProperty.call(LEVEL_NAMES, v) ? LEVEL_NAMES[v] : undefined;
}

/** A decimal-digits integer in range, else undefined ("1e3", "1.5" and "+5" do not parse). */
function intText(raw: string, r: IntRule): number | undefined {
  if (!/^[0-9]+$/.test(raw)) return undefined;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= r.min && n <= r.max ? n : undefined;
}

function intArg(v: unknown, name: string, r: IntRule): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < r.min || v > r.max) {
    throw new RangeError(`@superbased/sdk: ${name} must be an integer from ${r.min} to ${r.max}, got ${String(v)}`);
  }
  return v;
}

/**
 * Resolve the collector options: the explicit argument, then the
 * SUPERBASED_* variable, then the default. Throws a RangeError for an
 * explicit value that does not parse or is out of range; an env value that
 * does not is ignored with one warning naming the variable.
 */
export function resolveCollectorOptions(explicit: CollectorOptions, env: Env): CollectorSettings {
  const warnings: string[] = [];
  const warningNames: string[] = [];
  const warn = (name: string, line: string) => {
    warningNames.push(name);
    warnings.push(line);
  };
  const ignored = (name: string, raw: string, want: string) =>
    warn(name, `${name}=${JSON.stringify(raw.slice(0, 64))} is not ${want}: ignored, so the next source applies`);

  // logs
  let logs: LogMode = "off";
  let logsSource: OptionSource = "default";
  if (explicit.logs !== undefined) {
    const v = typeof explicit.logs === "string" ? enumValue(LOG_MODES, explicit.logs) : undefined;
    if (!v) throw new RangeError(`@superbased/sdk: logs must be one of ${LOG_MODES.join(", ")}, got ${JSON.stringify(explicit.logs)}`);
    logs = v;
    logsSource = "argument";
  } else {
    const raw = envValue(env, "SUPERBASED_LOGS");
    if (raw !== undefined) {
      const v = enumValue(LOG_MODES, raw);
      if (v) {
        logs = v;
        logsSource = "env";
      } else ignored("SUPERBASED_LOGS", raw, `one of ${LOG_MODES.join(", ")}`);
    }
  }

  // log_level
  let level: number | undefined;
  let levelFrom = "";
  if (explicit.logLevel !== undefined) {
    level = typeof explicit.logLevel === "string" ? levelValue(explicit.logLevel) : undefined;
    if (level === undefined) {
      throw new RangeError(`@superbased/sdk: logLevel must be one of ${Object.keys(LEVEL_NAMES).join(", ")}, got ${JSON.stringify(explicit.logLevel)}`);
    }
    levelFrom = "logLevel";
  } else {
    const raw = envValue(env, "SUPERBASED_LOG_LEVEL");
    if (raw !== undefined) {
      level = levelValue(raw);
      if (level === undefined) ignored("SUPERBASED_LOG_LEVEL", raw, `a level (${Object.keys(LEVEL_NAMES).join(", ")})`);
      else levelFrom = "SUPERBASED_LOG_LEVEL";
    }
  }
  let logFloor = logs === "off" ? 0 : DEFAULT_FLOORS[logs];
  if (logs !== "off" && level !== undefined) {
    if (logs === "errors" && level < SEVERITY_ERROR) {
      warn(levelFrom, `${levelFrom} is below ERROR, which has no effect in errors mode (the floor stays ERROR); use logs "all" to send lower levels`);
    } else {
      logFloor = level;
    }
  }

  // integers
  const int = (v: unknown, opt: string, r: IntRule): number => {
    if (v !== undefined) return intArg(v, opt, r);
    const raw = envValue(env, r.env);
    if (raw === undefined) return r.def;
    const n = intText(raw, r);
    if (n === undefined) {
      ignored(r.env, raw, `an integer from ${r.min} to ${r.max}`);
      return r.def;
    }
    return n;
  };
  const logRate = int(explicit.logRate, "logRate", RATE);
  const logBodyMaxChars = int(explicit.logBodyMaxChars, "logBodyMaxChars", BODY);

  // booleans, read as SUPERBASED_CAPTURE_CONTENT is read
  const bool = (v: unknown, opt: string, name: string): boolean => {
    if (v !== undefined) {
      if (typeof v !== "boolean") throw new RangeError(`@superbased/sdk: ${opt} must be a boolean, got ${JSON.stringify(v)}`);
      return v;
    }
    const raw = envValue(env, name);
    return raw === undefined ? false : !FALSE_WORDS.includes(raw.toLowerCase());
  };
  const logAttributes = bool(explicit.logAttributes, "logAttributes", "SUPERBASED_LOG_ATTRIBUTES");
  const logConsole = bool(explicit.logConsole, "logConsole", "SUPERBASED_LOG_CONSOLE");

  // metrics
  let metrics: MetricsMode = "off";
  let metricsSource: OptionSource = "default";
  if (explicit.metrics !== undefined) {
    const v = typeof explicit.metrics === "string" ? enumValue(METRICS_MODES, explicit.metrics) : undefined;
    if (!v) throw new RangeError(`@superbased/sdk: metrics must be one of ${METRICS_MODES.join(", ")}, got ${JSON.stringify(explicit.metrics)}`);
    metrics = v;
    metricsSource = "argument";
  } else {
    const raw = envValue(env, "SUPERBASED_METRICS");
    if (raw !== undefined) {
      const v = enumValue(METRICS_MODES, raw);
      if (v) {
        metrics = v;
        metricsSource = "env";
      } else ignored("SUPERBASED_METRICS", raw, `one of ${METRICS_MODES.join(", ")} (host metrics are a sidecar's job)`);
    }
  }
  const metricsIntervalMs = int(explicit.metricsIntervalMs, "metricsIntervalMs", INTERVAL);

  return {
    logs,
    logsSource,
    logFloor,
    logRate,
    logBurst: 2 * logRate,
    logBodyMaxChars,
    logAttributes,
    logConsole,
    metrics,
    metricsSource,
    metricsIntervalMs,
    warnings,
    warningNames,
  };
}

/** The environment markers of a serverless runtime (set and not empty). */
export const SERVERLESS_ENV_MARKERS = ["AWS_LAMBDA_FUNCTION_NAME", "FUNCTIONS_WORKER_RUNTIME", "FUNCTION_TARGET", "VERCEL"] as const;

/** The marker that says this runtime is serverless, or "". */
export function serverlessMarker(env: Env): string {
  for (const m of SERVERLESS_ENV_MARKERS) if (envValue(env, m) !== undefined) return m;
  return "";
}
