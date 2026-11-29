/**
 * Tool guards (AI gateway wave 2, lane W2-RUN, gap row J4; the shared cases
 * are `tool_guard` in `sdk/contract/ai-gateway-cases.json`).
 *
 * A guard decides, before an agent runs a tool the model asked for, whether
 * to run it. Rules are walked top-down; a rule matches when its `tool` is the
 * call's tool name or `*` and every key of its optional `args` is in the
 * call's arguments with an equal JSON value (numbers by value, objects in any
 * key order, `"1"` is not `1`). The first match decides; no match is allow.
 *
 * - `allow`: run the tool.
 * - `block`: do not run it; tell the model `message`.
 * - `substitute`: do not run it; return `result` as the tool's result.
 * - `defer`: do not run it; ask the user.
 * - `retry`: do not run it; ask the model to try again with `message`. A
 *   retry rule allows `maxRetries` retries (default 1) per guard and tool
 *   name; past them the call is blocked with "retry limit reached".
 */

/** What a guard does with a tool call. */
export type ToolAction = "allow" | "block" | "substitute" | "defer" | "retry";

const ACTIONS: ReadonlySet<string> = new Set(["allow", "block", "substitute", "defer", "retry"]);

/** The message a retry rule past its retries blocks with. */
export const RETRY_LIMIT_MESSAGE = "retry limit reached";

/** One guard rule. */
export interface ToolRule {
  /** The tool name, or `*` for any tool. */
  tool: string;
  /** Argument values the call must carry (a subset, compared as JSON). */
  args?: Record<string, unknown>;
  action: ToolAction;
  /** What the model (block, retry) or the user (defer) is told. */
  message?: string;
  /** The tool result a `substitute` returns (required for substitute; null is a result). */
  result?: unknown;
  /** The retries a `retry` rule allows per tool name (default 1). */
  maxRetries?: number;
}

/** A guard's decision for one call: `message` for block, defer and retry; `result` for substitute. */
export interface ToolDecision {
  action: ToolAction;
  message?: string;
  result?: unknown;
}

/** A rule is not usable (`problem` is `bad_rule`). */
export class ToolRuleError extends Error {
  readonly problem = "bad_rule" as const;
  constructor(message: string) {
    super(message);
    this.name = "ToolRuleError";
  }
}

/** A guard did not let a tool run ({@link ToolGuard.run}); `toolMessage` is the decision's message ("" when the rule has none). */
export class ToolGuardError extends Error {
  readonly tool: string;
  readonly action: ToolAction;
  readonly toolMessage: string;
  constructor(tool: string, action: ToolAction, toolMessage: string, fallback: string) {
    super(toolMessage || fallback);
    this.name = "ToolGuardError";
    this.tool = tool;
    this.action = action;
    this.toolMessage = toolMessage;
  }
}

/** The guard blocked the call: tell the model `toolMessage`. */
export class ToolBlockedError extends ToolGuardError {
  constructor(tool: string, message: string) {
    super(tool, "block", message, `the tool guard blocked ${tool}`);
    this.name = "ToolBlockedError";
  }
}

/** The guard deferred the call to the user. */
export class ToolDeferredError extends ToolGuardError {
  constructor(tool: string, message: string) {
    super(tool, "defer", message, `the tool guard deferred ${tool} to the user`);
    this.name = "ToolDeferredError";
  }
}

/** The guard asks the model to try the call again: tell it `toolMessage`. */
export class ToolRetryError extends ToolGuardError {
  constructor(tool: string, message: string) {
    super(tool, "retry", message, `the tool guard asks the model to retry ${tool}`);
    this.name = "ToolRetryError";
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const has = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** JSON equality: numbers by value, objects by key set (any order), arrays in order, no coercion. */
export function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((x, i) => jsonEqual(x, b[i]));
  }
  if (isObj(a) && isObj(b)) {
    const ka = Object.keys(a);
    if (ka.length !== Object.keys(b).length) return false;
    return ka.every((k) => has(b, k) && jsonEqual(a[k], b[k]));
  }
  return false;
}

interface CompiledRule {
  tool: string;
  args: Record<string, unknown> | null;
  action: ToolAction;
  message: string;
  result: unknown;
  maxRetries: number;
}

function compile(r: ToolRule, i: number): CompiledRule {
  const where = `tool guard rule ${i + 1}`;
  if (!isObj(r)) throw new ToolRuleError(`${where} is not an object`);
  if (typeof r.tool !== "string" || !r.tool) throw new ToolRuleError(`${where} names no tool (a name, or *)`);
  if (typeof r.action !== "string" || !ACTIONS.has(r.action)) {
    throw new ToolRuleError(`${where}: action ${JSON.stringify(r.action)} is not allow, block, substitute, defer or retry`);
  }
  if (!absent(r.args) && !isObj(r.args)) throw new ToolRuleError(`${where}: args is not an object`);
  if (!absent(r.message) && typeof r.message !== "string") throw new ToolRuleError(`${where}: message is not a string`);
  if (r.action === "substitute" && !has(r, "result")) throw new ToolRuleError(`${where}: a substitute rule needs a result`);
  let maxRetries = 1;
  if (r.action === "retry" && !absent(r.maxRetries)) {
    if (typeof r.maxRetries !== "number" || !Number.isInteger(r.maxRetries) || r.maxRetries < 1) {
      throw new ToolRuleError(`${where}: maxRetries must be a whole number of at least 1, not ${JSON.stringify(r.maxRetries)}`);
    }
    maxRetries = r.maxRetries;
  }
  return { tool: r.tool, args: isObj(r.args) ? r.args : null, action: r.action, message: r.message ?? "", result: r.result, maxRetries };
}

function absent(v: unknown): v is null | undefined {
  return v === null || v === undefined;
}

/**
 * A tool guard: {@link check} decides one call; {@link run} decides and runs.
 * Throws {@link ToolRuleError} at construction for a rule with no tool, an
 * unknown action, a substitute with no result or `maxRetries` below 1.
 */
export class ToolGuard {
  private readonly rules: readonly CompiledRule[];
  private readonly retries = new Map<string, number>();

  constructor(rules: readonly ToolRule[] = []) {
    if (!Array.isArray(rules)) throw new ToolRuleError("tool guard rules are not a list");
    this.rules = rules.map(compile);
  }

  /** The decision for one call of `tool` with `args`. A retry decision is counted against the tool's retries. */
  check(tool: string, args?: Record<string, unknown> | null): ToolDecision {
    const a = isObj(args) ? args : {};
    for (const r of this.rules) {
      if (r.tool !== "*" && r.tool !== tool) continue;
      if (r.args && !Object.keys(r.args).every((k) => has(a, k) && jsonEqual(r.args![k], a[k]))) continue;
      switch (r.action) {
        case "allow":
          return { action: "allow" };
        case "substitute":
          return { action: "substitute", result: r.result };
        case "retry": {
          const used = this.retries.get(tool) ?? 0;
          if (used >= r.maxRetries) return { action: "block", message: RETRY_LIMIT_MESSAGE };
          this.retries.set(tool, used + 1);
          return { action: "retry", message: r.message };
        }
        default:
          return { action: r.action, message: r.message };
      }
    }
    return { action: "allow" };
  }

  /**
   * Decide a call and act on it: allow runs `fn` and returns its result;
   * substitute returns the rule's result without running it; block, defer
   * and retry reject with {@link ToolBlockedError}, {@link ToolDeferredError}
   * or {@link ToolRetryError} carrying the message.
   */
  async run<T>(tool: string, args: Record<string, unknown> | null | undefined, fn: () => T | Promise<T>): Promise<T> {
    const d = this.check(tool, args);
    switch (d.action) {
      case "allow":
        return await fn();
      case "substitute":
        return d.result as T;
      case "block":
        throw new ToolBlockedError(tool, d.message ?? "");
      case "defer":
        throw new ToolDeferredError(tool, d.message ?? "");
      default:
        throw new ToolRetryError(tool, d.message ?? "");
    }
  }
}
