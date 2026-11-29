package app.superbased.sdk;

import java.util.Map;

/**
 * The limits of a run (AI gateway wave 2, lane W2-RUN, gap row J3; shared
 * cases {@code usage_limits} in {@code sdk/contract/ai-gateway-cases.json}).
 * A limit that is not set is unlimited; a set limit is a positive finite
 * number, and {@code iterations}, {@code toolCalls} and {@code tokens} are
 * whole. Anything else is the problem {@code bad_limit}
 * ({@link RunLimits.ProblemException}). {@link RunLimits} counts against them
 * in this process; {@link Runs#start} declares them to the gateway.
 *
 * <pre>{@code
 * UsageLimits limits = UsageLimits.builder().iterations(20).usd(0.5).wallClockSeconds(300).build();
 * }</pre>
 */
public final class UsageLimits {
  private final Long iterations;
  private final Long toolCalls;
  private final Double usd;
  private final Long tokens;
  private final Double wallClockSeconds;

  private UsageLimits(Long iterations, Long toolCalls, Double usd, Long tokens, Double wallClockSeconds) {
    this.iterations = iterations;
    this.toolCalls = toolCalls;
    this.usd = usd;
    this.tokens = tokens;
    this.wallClockSeconds = wallClockSeconds;
  }

  /** No limits: everything passes. */
  public static UsageLimits none() {
    return new UsageLimits(null, null, null, null, null);
  }

  public static Builder builder() {
    return new Builder();
  }

  /**
   * The limits from a JSON-shaped map with the contract's keys
   * ({@code iterations}, {@code tool_calls}, {@code usd}, {@code tokens},
   * {@code wall_clock_seconds}); a null or absent value is unlimited, a value
   * that is not a positive number (whole where it must be) is
   * {@code bad_limit}.
   */
  public static UsageLimits fromMap(Map<String, ?> m) {
    Builder b = builder();
    if (m == null) {
      return b.build();
    }
    return b.iterations(number(m.get("iterations"), "iterations"))
        .toolCalls(number(m.get("tool_calls"), "tool_calls"))
        .usd(number(m.get("usd"), "usd"))
        .tokens(number(m.get("tokens"), "tokens"))
        .wallClockSeconds(number(m.get("wall_clock_seconds"), "wall_clock_seconds"))
        .build();
  }

  private static Number number(Object v, String name) {
    if (v == null) {
      return null;
    }
    if (!(v instanceof Number)) {
      throw new RunLimits.ProblemException(RunLimits.BAD_LIMIT, name + " must be a number, not " + v);
    }
    return (Number) v;
  }

  /** Model requests (the gateway's run cap {@code requests}), or null. */
  public Long iterations() {
    return iterations;
  }

  /** Tool calls, counted in this process only (never sent), or null. */
  public Long toolCalls() {
    return toolCalls;
  }

  /** Spend in USD, or null. */
  public Double usd() {
    return usd;
  }

  /** Tokens recorded plus the next request's estimate, or null. */
  public Long tokens() {
    return tokens;
  }

  /** Seconds since the limiter started, or null (sent rounded up to whole seconds). */
  public Double wallClockSeconds() {
    return wallClockSeconds;
  }

  @Override
  public String toString() {
    return "UsageLimits{iterations=" + iterations + ", toolCalls=" + toolCalls + ", usd=" + usd + ", tokens=" + tokens + ", wallClockSeconds=" + wallClockSeconds + "}";
  }

  /** Builds {@link UsageLimits}; a null value is unlimited. Validation happens in {@link #build()}. */
  public static final class Builder {
    private Number iterations;
    private Number toolCalls;
    private Number usd;
    private Number tokens;
    private Number wallClockSeconds;

    private Builder() {}

    public Builder iterations(Number v) {
      iterations = v;
      return this;
    }

    public Builder toolCalls(Number v) {
      toolCalls = v;
      return this;
    }

    public Builder usd(Number v) {
      usd = v;
      return this;
    }

    public Builder tokens(Number v) {
      tokens = v;
      return this;
    }

    public Builder wallClockSeconds(Number v) {
      wallClockSeconds = v;
      return this;
    }

    /**
     * @throws RunLimits.ProblemException {@code bad_limit} for a limit that is
     *     not a positive finite number, or not whole where it must be
     */
    public UsageLimits build() {
      return new UsageLimits(
          whole(iterations, "iterations"), whole(toolCalls, "toolCalls"), positive(usd, "usd"), whole(tokens, "tokens"), positive(wallClockSeconds, "wallClockSeconds"));
    }

    private static Double positive(Number v, String name) {
      if (v == null) {
        return null;
      }
      double d = v.doubleValue();
      if (!Double.isFinite(d) || d <= 0) {
        throw new RunLimits.ProblemException(RunLimits.BAD_LIMIT, name + " must be a positive number, not " + v);
      }
      return d;
    }

    private static Long whole(Number v, String name) {
      Double d = positive(v, name);
      if (d == null) {
        return null;
      }
      if (d != Math.rint(d) || d > Long.MAX_VALUE) {
        throw new RunLimits.ProblemException(RunLimits.BAD_LIMIT, name + " must be a positive whole number, not " + v);
      }
      return v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte ? v.longValue() : (long) (double) d;
    }
  }
}
