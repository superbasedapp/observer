/**
 * A second copy of `@opentelemetry/api` beside the one the SDK's tracing is
 * registered with (review AE-7).
 *
 * The API keeps the process's tracer provider in one global, stamped with the
 * version of the copy that registered it. Another copy reads that global only
 * when its own version is compatible (the API's rule: the same major, its
 * minor no newer than the global's, no prerelease tag); otherwise every span
 * it starts is a non-recording span, with no error. npm installs two copies
 * when an instrumentation needs a newer API than the SDK's OpenTelemetry
 * line accepts (for example `@opentelemetry/instrumentation-http` 0.302 with
 * API 1.10 next to the SDK's 1.9), and the app's server and client spans are
 * then silently not recorded.
 *
 * `strandedApiCopies()` finds such copies: those loaded through CommonJS, and
 * those the app and its installed `@opentelemetry/instrumentation*` packages
 * would load. Node only; anything it cannot read is skipped.
 */
import { readFileSync, readdirSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

/** One copy of `@opentelemetry/api`: its version and its package folder. */
export interface ApiCopy {
  version: string;
  path: string;
}

const GLOBAL_KEY = Symbol.for("opentelemetry.js.api.1");
const SEMVER = /^(\d+)\.(\d+)\.(\d+)(-.+)?$/;

/** The version of the API copy that registered the process's global state, or "" when none has. */
export function globalApiVersion(): string {
  const g = (globalThis as Record<symbol, { version?: unknown } | undefined>)[GLOBAL_KEY];
  return typeof g?.version === "string" ? g.version : "";
}

/** Whether a copy at version `copy` reads a global registered at `global`: the API's own rule. */
export function readsGlobal(copy: string, global: string): boolean {
  if (copy === global) return true;
  const c = SEMVER.exec(copy);
  const g = SEMVER.exec(global);
  if (!c || !g || c[4] || g[4]) return false;
  if (c[1] !== g[1]) return false;
  if (c[1] === "0") return c[2] === g[2] && +c[3] <= +g[3];
  return +c[2] <= +g[2];
}

function versionAt(dir: string): string {
  try {
    const v = (JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { version?: unknown }).version;
    return typeof v === "string" ? v : "";
  } catch {
    return "";
  }
}

function realDir(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}

const LOADED = /^(.*[\\/]node_modules[\\/]@opentelemetry[\\/]api)[\\/]/;

/** The package folders of the API copies CommonJS has loaded. */
function loadedDirs(): string[] {
  const out: string[] = [];
  let cache: Record<string, unknown> | undefined;
  try {
    cache = createRequire(join(process.cwd(), "noop.js")).cache;
  } catch {
    return out;
  }
  for (const k of Object.keys(cache ?? {})) {
    const m = LOADED.exec(k);
    if (m) out.push(m[1]);
  }
  return out;
}

/** The API copy `from` resolves (the package folder), or "". */
function resolvedFrom(from: string): string {
  try {
    return dirname(createRequire(from).resolve("@opentelemetry/api/package.json"));
  } catch {
    return "";
  }
}

/** The app's anchors: its entry script, then the working directory. */
function anchors(): string[] {
  const out: string[] = [];
  const entry = process.argv?.[1];
  if (entry) out.push(realDir(entry));
  out.push(join(process.cwd(), "noop.js"));
  return out;
}

/** The API copies the app and its installed OpenTelemetry instrumentations would load. */
function installedDirs(): string[] {
  const out: string[] = [];
  for (const a of anchors()) {
    const app = resolvedFrom(a);
    if (app) out.push(app);
    // Each installed instrumentation resolves the API from its own folder.
    let scope = "";
    for (const pkg of ["@opentelemetry/api/package.json", "@opentelemetry/instrumentation/package.json"]) {
      try {
        scope = dirname(dirname(createRequire(a).resolve(pkg)));
        break;
      } catch {
        // not installed at the app
      }
    }
    if (!scope) continue;
    let names: string[] = [];
    try {
      names = readdirSync(scope).filter((n) => n.startsWith("instrumentation"));
    } catch {
      continue;
    }
    for (const n of names) {
      const own = resolvedFrom(join(scope, n, "package.json"));
      if (own) out.push(own);
    }
  }
  return out;
}

/**
 * The API copies, loaded or installed for the app, whose spans are not
 * recorded because they cannot read the global the SDK's tracing is
 * registered in. Empty when no global is registered yet, outside Node, or
 * when every copy reads it.
 */
export function strandedApiCopies(): ApiCopy[] {
  const global = globalApiVersion();
  if (!global || typeof process === "undefined" || typeof process.cwd !== "function") return [];
  const seen = new Map<string, ApiCopy>();
  let dirs: string[] = [];
  try {
    dirs = [...loadedDirs(), ...installedDirs()];
  } catch {
    return [];
  }
  for (const d of dirs) {
    const path = realDir(d);
    if (seen.has(path)) continue;
    const version = versionAt(path);
    if (version && !readsGlobal(version, global)) seen.set(path, { version, path });
  }
  return [...seen.values()];
}

/** The one warning for a stranded copy. */
export function strandedApiWarning(c: ApiCopy, global: string): string {
  return (
    `a second copy of @opentelemetry/api (${c.version}, at ${c.path}) cannot see the tracing the SDK registered ` +
    `with @opentelemetry/api ${global}: spans started through it are not recorded. Install OpenTelemetry packages ` +
    "that share one @opentelemetry/api (see the SDK's OpenTelemetry versions in its README)"
  );
}
