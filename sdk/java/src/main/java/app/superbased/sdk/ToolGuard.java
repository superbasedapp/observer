package app.superbased.sdk;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Tool guards (AI gateway wave 2, lane W2-RUN, gap row J4; shared cases
 * {@code tool_guard} in {@code sdk/contract/ai-gateway-cases.json}).
 *
 * <p>A guard decides, before an agent runs a tool the model asked for,
 * whether to run it. Rules are walked top-down; a rule matches when its tool
 * is the call's tool name or {@code *} and every key of its optional args is
 * in the call's arguments with an equal JSON value ({@link #jsonEqual}:
 * numbers by value, objects in any key order, {@code "1"} is not {@code 1}).
 * The first match decides; no match is allow.
 *
 * <ul>
 *   <li>{@code allow}: run the tool.
 *   <li>{@code block}: do not run it; tell the model the message.
 *   <li>{@code substitute}: do not run it; return the rule's result as the tool's result.
 *   <li>{@code defer}: do not run it; ask the user.
 *   <li>{@code retry}: do not run it; ask the model to try again with the message. A retry
 *       rule allows {@code maxRetries} retries (default 1) per guard and tool name; past
 *       them the call is blocked with "retry limit reached".
 * </ul>
 *
 * <pre>{@code
 * ToolGuard guard = new ToolGuard(List.of(
 *     ToolGuard.Rule.block("delete_file", "deleting files is not allowed"),
 *     ToolGuard.Rule.defer("send_email", "confirm before sending")));
 * Object result = guard.run("search", args, () -> search(args));
 * }</pre>
 *
 * <p>Thread-safe.
 */
public final class ToolGuard {
  public static final String ALLOW = "allow";
  public static final String BLOCK = "block";
  public static final String SUBSTITUTE = "substitute";
  public static final String DEFER = "defer";
  public static final String RETRY = "retry";
  /** {@link RuleException#problem()}. */
  public static final String BAD_RULE = "bad_rule";
  /** The message a retry rule past its retries blocks with. */
  public static final String RETRY_LIMIT_MESSAGE = "retry limit reached";

  private static final Set<String> ACTIONS = Set.of(ALLOW, BLOCK, SUBSTITUTE, DEFER, RETRY);

  /** A rule is not usable ({@link #problem()} is {@code bad_rule}). */
  public static final class RuleException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;

    RuleException(String message) {
      super(message);
    }

    public String problem() {
      return BAD_RULE;
    }
  }

  /** One guard rule. Build one with the factories or {@link #fromMap}; a bad rule throws {@link RuleException}. */
  public static final class Rule {
    final String tool;
    final Map<String, Object> args;
    final String action;
    final String message;
    final Object result;
    final int maxRetries;

    private Rule(String tool, Map<String, ?> args, String action, String message, boolean hasResult, Object result, Number maxRetries) {
      if (tool == null || tool.isEmpty()) {
        throw new RuleException("a tool guard rule names no tool (a name, or *)");
      }
      if (action == null || !ACTIONS.contains(action)) {
        throw new RuleException("action " + action + " is not allow, block, substitute, defer or retry");
      }
      if (SUBSTITUTE.equals(action) && !hasResult) {
        throw new RuleException("a substitute rule needs a result");
      }
      int retries = 1;
      if (RETRY.equals(action) && maxRetries != null) {
        double d = maxRetries.doubleValue();
        if (d != Math.rint(d) || d < 1 || d > Integer.MAX_VALUE) {
          throw new RuleException("maxRetries must be a whole number of at least 1, not " + maxRetries);
        }
        retries = (int) d;
      }
      this.tool = tool;
      this.args = args == null ? null : Collections.unmodifiableMap(new LinkedHashMap<>(args));
      this.action = action;
      this.message = message == null ? "" : message;
      this.result = result;
      this.maxRetries = retries;
    }

    /** Run the tool. */
    public static Rule allow(String tool) {
      return new Rule(tool, null, ALLOW, null, false, null, null);
    }

    /** Do not run the tool; tell the model {@code message}. */
    public static Rule block(String tool, String message) {
      return new Rule(tool, null, BLOCK, message, false, null, null);
    }

    /** Do not run the tool; return {@code result} (null is a result) as its result. */
    public static Rule substitute(String tool, Object result) {
      return new Rule(tool, null, SUBSTITUTE, null, true, result, null);
    }

    /** Do not run the tool; ask the user ({@code message}). */
    public static Rule defer(String tool, String message) {
      return new Rule(tool, null, DEFER, message, false, null, null);
    }

    /** Do not run the tool; ask the model to try again with {@code message}, up to {@code maxRetries} times per tool name. */
    public static Rule retry(String tool, String message, int maxRetries) {
      return new Rule(tool, null, RETRY, message, false, null, maxRetries);
    }

    /** A copy of this rule that matches only calls carrying these argument values. */
    public Rule withArgs(Map<String, ?> args) {
      return new Rule(tool, args, action, message, SUBSTITUTE.equals(action), result, maxRetries);
    }

    /**
     * A rule from a JSON-shaped map with the contract's keys: {@code tool},
     * {@code args} (optional), {@code action}, {@code message},
     * {@code result} (substitute; the key must be present) and
     * {@code max_retries} (retry).
     */
    @SuppressWarnings("unchecked")
    public static Rule fromMap(Map<String, ?> m) {
      if (m == null) {
        throw new RuleException("a tool guard rule is not an object");
      }
      Object tool = m.get("tool");
      Object action = m.get("action");
      Object message = m.get("message");
      Object args = m.get("args");
      Object retries = m.get("max_retries");
      if (tool != null && !(tool instanceof String)) {
        throw new RuleException("tool is not a string");
      }
      if (action != null && !(action instanceof String)) {
        throw new RuleException("action is not a string");
      }
      if (message != null && !(message instanceof String)) {
        throw new RuleException("message is not a string");
      }
      if (args != null && !(args instanceof Map)) {
        throw new RuleException("args is not an object");
      }
      if (retries != null && !(retries instanceof Number)) {
        throw new RuleException("max_retries is not a number");
      }
      return new Rule((String) tool, (Map<String, ?>) args, (String) action, (String) message, m.containsKey("result"), m.get("result"), (Number) retries);
    }

    public String tool() {
      return tool;
    }

    public String action() {
      return action;
    }

    public String message() {
      return message;
    }
  }

  /** A guard's decision for one call: {@link #message()} for block, defer and retry, {@link #result()} for substitute. */
  public static final class Decision {
    private final String action;
    private final String message;
    private final boolean hasResult;
    private final Object result;

    private Decision(String action, String message, boolean hasResult, Object result) {
      this.action = action;
      this.message = message;
      this.hasResult = hasResult;
      this.result = result;
    }

    /** {@code allow}, {@code block}, {@code substitute}, {@code defer} or {@code retry}. */
    public String action() {
      return action;
    }

    /** The message for block, defer and retry ("" when the rule has none); null for allow and substitute. */
    public String message() {
      return message;
    }

    /** Whether this is a substitute decision carrying a result. */
    public boolean hasResult() {
      return hasResult;
    }

    /** The substitute result (may be null). */
    public Object result() {
      return result;
    }

    @Override
    public String toString() {
      return "Decision{action=" + action + (message != null ? ", message=" + message : "") + (hasResult ? ", result=" + result : "") + "}";
    }
  }

  /** A guard did not let a tool run ({@link #run}); {@link #toolMessage()} is the decision's message ("" when the rule has none). */
  public static class ToolGuardException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final String tool;
    private final String action;
    private final String toolMessage;

    ToolGuardException(String tool, String action, String toolMessage, String fallback) {
      super(toolMessage.isEmpty() ? fallback : toolMessage);
      this.tool = tool;
      this.action = action;
      this.toolMessage = toolMessage;
    }

    public String tool() {
      return tool;
    }

    public String action() {
      return action;
    }

    /** What the model (block, retry) or the user (defer) is told. */
    public String toolMessage() {
      return toolMessage;
    }
  }

  /** The guard blocked the call. */
  public static final class ToolBlockedException extends ToolGuardException {
    private static final long serialVersionUID = 1L;

    ToolBlockedException(String tool, String message) {
      super(tool, BLOCK, message, "the tool guard blocked " + tool);
    }
  }

  /** The guard deferred the call to the user. */
  public static final class ToolDeferredException extends ToolGuardException {
    private static final long serialVersionUID = 1L;

    ToolDeferredException(String tool, String message) {
      super(tool, DEFER, message, "the tool guard deferred " + tool + " to the user");
    }
  }

  /** The guard asks the model to try the call again. */
  public static final class ToolRetryException extends ToolGuardException {
    private static final long serialVersionUID = 1L;

    ToolRetryException(String tool, String message) {
      super(tool, RETRY, message, "the tool guard asks the model to retry " + tool);
    }
  }

  private final List<Rule> rules;
  private final Map<String, Integer> retries = new HashMap<>();

  /** A guard over {@code rules}, walked in order. */
  public ToolGuard(List<Rule> rules) {
    List<Rule> out = new ArrayList<>();
    if (rules != null) {
      for (Rule r : rules) {
        if (r == null) {
          throw new RuleException("a tool guard rule is null");
        }
        out.add(r);
      }
    }
    this.rules = Collections.unmodifiableList(out);
  }

  /** A guard over JSON-shaped rules ({@link Rule#fromMap}). */
  public static ToolGuard fromMaps(List<? extends Map<String, ?>> rules) {
    List<Rule> out = new ArrayList<>();
    if (rules != null) {
      for (Map<String, ?> m : rules) {
        out.add(Rule.fromMap(m));
      }
    }
    return new ToolGuard(out);
  }

  /** The decision for one call of {@code tool} with {@code args}. A retry decision is counted against the tool's retries. */
  public synchronized Decision check(String tool, Map<String, ?> args) {
    Map<String, ?> a = args == null ? Map.of() : args;
    for (Rule r : rules) {
      if (!"*".equals(r.tool) && !r.tool.equals(tool)) {
        continue;
      }
      if (r.args != null && !matches(r.args, a)) {
        continue;
      }
      switch (r.action) {
        case ALLOW:
          return new Decision(ALLOW, null, false, null);
        case SUBSTITUTE:
          return new Decision(SUBSTITUTE, null, true, r.result);
        case RETRY:
          int used = retries.getOrDefault(tool, 0);
          if (used >= r.maxRetries) {
            return new Decision(BLOCK, RETRY_LIMIT_MESSAGE, false, null);
          }
          retries.put(tool, used + 1);
          return new Decision(RETRY, r.message, false, null);
        default:
          return new Decision(r.action, r.message, false, null);
      }
    }
    return new Decision(ALLOW, null, false, null);
  }

  private static boolean matches(Map<String, Object> want, Map<String, ?> got) {
    for (Map.Entry<String, Object> e : want.entrySet()) {
      if (!got.containsKey(e.getKey()) || !jsonEqual(e.getValue(), got.get(e.getKey()))) {
        return false;
      }
    }
    return true;
  }

  /**
   * Decide a call and act on it: allow runs {@code fn} and returns its
   * result; substitute returns the rule's result without running it; block,
   * defer and retry throw {@link ToolBlockedException},
   * {@link ToolDeferredException} or {@link ToolRetryException} carrying the
   * message.
   */
  public Object run(String tool, Map<String, ?> args, Supplier<?> fn) {
    Decision d = check(tool, args);
    switch (d.action()) {
      case ALLOW:
        return fn.get();
      case SUBSTITUTE:
        return d.result();
      case BLOCK:
        throw new ToolBlockedException(tool, d.message());
      case DEFER:
        throw new ToolDeferredException(tool, d.message());
      default:
        throw new ToolRetryException(tool, d.message());
    }
  }

  /**
   * JSON equality of two parsed JSON values: numbers by value (a
   * {@code Long} 1 equals a {@code Double} 1.0), maps by key set in any
   * order, lists in order, strings, booleans and null by equality; no
   * coercion between kinds.
   */
  public static boolean jsonEqual(Object a, Object b) {
    if (a == null || b == null) {
      return a == b;
    }
    if (a instanceof Number && b instanceof Number) {
      BigDecimal x = decimal((Number) a);
      BigDecimal y = decimal((Number) b);
      return x != null && y != null ? x.compareTo(y) == 0 : ((Number) a).doubleValue() == ((Number) b).doubleValue();
    }
    if (a instanceof Map && b instanceof Map) {
      Map<?, ?> x = (Map<?, ?>) a;
      Map<?, ?> y = (Map<?, ?>) b;
      if (x.size() != y.size()) {
        return false;
      }
      for (Map.Entry<?, ?> e : x.entrySet()) {
        if (!y.containsKey(e.getKey()) || !jsonEqual(e.getValue(), y.get(e.getKey()))) {
          return false;
        }
      }
      return true;
    }
    if (a instanceof List && b instanceof List) {
      List<?> x = (List<?>) a;
      List<?> y = (List<?>) b;
      if (x.size() != y.size()) {
        return false;
      }
      for (int i = 0; i < x.size(); i++) {
        if (!jsonEqual(x.get(i), y.get(i))) {
          return false;
        }
      }
      return true;
    }
    if (a instanceof String && b instanceof String || a instanceof Boolean && b instanceof Boolean) {
      return a.equals(b);
    }
    return false;
  }

  /** An exact decimal for a finite number, or null (NaN, infinities). */
  private static BigDecimal decimal(Number n) {
    if (n instanceof BigDecimal) {
      return (BigDecimal) n;
    }
    if (n instanceof Long || n instanceof Integer || n instanceof Short || n instanceof Byte) {
      return BigDecimal.valueOf(n.longValue());
    }
    if (n instanceof java.math.BigInteger) {
      return new BigDecimal((java.math.BigInteger) n);
    }
    double d = n.doubleValue();
    return Double.isFinite(d) ? new BigDecimal(d) : null;
  }
}
