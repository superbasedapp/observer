package app.superbased.sdk;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * Runs and usage limits counted in this process (AI gateway wave 2, lane
 * W2-RUN, gap row J3; shared cases {@code run_headers}, {@code run_start}
 * and {@code usage_limits} in {@code sdk/contract/ai-gateway-cases.json}).
 *
 * <p>A run is one agent task: its model requests and tool calls, and the
 * child runs it starts. A model request names its run with
 * {@link #runHeaders} ({@code X-SBO-Run-Id}, {@code X-SBO-Parent-Run-Id});
 * the gateway counts the run's requests, tokens and spend against the run's
 * caps (the org's or service's default run caps, lowered by what the app
 * declared with {@link Runs#start}) and refuses past them. A RunLimits
 * counts the same limits here, so an agent loop stops on its own without a
 * round trip: call {@link #checkRequest} before each model request with its
 * estimated input tokens ({@link TokenCount}), {@link #record} after each
 * response, and {@link #checkToolCall} before each tool call. A check that
 * fails throws {@link UsageLimitExceededException} and counts nothing. The
 * wall clock starts when the RunLimits is created.
 *
 * <pre>{@code
 * RunLimits run = RunLimits.builder(UsageLimits.builder().iterations(20).usd(0.5).build()).runId("job-7").build();
 * Runs.start(run, "checkout-api");               // the gateway holds the same caps
 * run.checkRequest(TokenCount.count(prompt));
 * // ... send the request with run.headers() ...
 * run.record(totalTokens, costUsd);
 * }</pre>
 *
 * <p>Thread-safe: the counters are guarded by the instance.
 */
public final class RunLimits {
  /** The header naming a request's run. */
  public static final String RUN_ID_HEADER = "X-SBO-Run-Id";
  /** The header naming the run's parent run. */
  public static final String PARENT_RUN_ID_HEADER = "X-SBO-Parent-Run-Id";

  /** {@link ProblemException#problem()}: a run or parent run id is not usable. */
  public static final String BAD_RUN_ID = "bad_run_id";
  /** {@link ProblemException#problem()}: a limit is not a positive number. */
  public static final String BAD_LIMIT = "bad_limit";
  /** {@link ProblemException#problem()}: no service. */
  public static final String BAD_SERVICE = "bad_service";

  private static final Pattern RUN_ID = Pattern.compile("[A-Za-z0-9._:-]{1,128}");

  /** The input to a run helper is not usable; {@link #problem()} says which part. */
  public static final class ProblemException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;
    private final String problem;

    ProblemException(String problem, String message) {
      super(message);
      this.problem = problem;
    }

    /** {@code bad_run_id}, {@code bad_limit} or {@code bad_service}. */
    public String problem() {
      return problem;
    }
  }

  private final UsageLimits limits;
  private final String runId;
  private final String parentRunId;
  private final LongSupplier nanoClock;
  private final long startedAt;
  private long requests;
  private long toolCalls;
  private long tokens;
  private double usd;

  private RunLimits(UsageLimits limits, String runId, String parentRunId, LongSupplier nanoClock) {
    checkRunIds(runId, parentRunId);
    this.limits = limits == null ? UsageLimits.none() : limits;
    this.runId = runId;
    this.parentRunId = parentRunId;
    this.nanoClock = nanoClock == null ? System::nanoTime : nanoClock;
    this.startedAt = this.nanoClock.getAsLong();
  }

  /** Limits with no run id (headers are empty). */
  public RunLimits(UsageLimits limits) {
    this(limits, null, null, null);
  }

  public static Builder builder(UsageLimits limits) {
    return new Builder(limits);
  }

  /** Builds a {@link RunLimits}. */
  public static final class Builder {
    private final UsageLimits limits;
    private String runId;
    private String parentRunId;
    private LongSupplier nanoClock;

    private Builder(UsageLimits limits) {
      this.limits = limits;
    }

    /** The run these limits are for: sent as {@code X-SBO-Run-Id} and in the run start. */
    public Builder runId(String v) {
      runId = v;
      return this;
    }

    /** The run that started this one. */
    public Builder parentRunId(String v) {
      parentRunId = v;
      return this;
    }

    /** The clock, in nanoseconds from any fixed origin (default {@link System#nanoTime}). */
    public Builder clock(LongSupplier nanos) {
      nanoClock = nanos;
      return this;
    }

    /** @throws ProblemException {@code bad_run_id} for a bad run or parent run id */
    public RunLimits build() {
      return new RunLimits(limits, runId, parentRunId, nanoClock);
    }
  }

  private static void checkRunIds(String runId, String parentRunId) {
    if (runId != null && !RUN_ID.matcher(runId).matches()) {
      throw new ProblemException(BAD_RUN_ID, "run id " + Json.write(runId) + " is not 1 to 128 letters, digits or . _ : -");
    }
    if (parentRunId == null) {
      return;
    }
    if (!RUN_ID.matcher(parentRunId).matches()) {
      throw new ProblemException(BAD_RUN_ID, "parent run id " + Json.write(parentRunId) + " is not 1 to 128 letters, digits or . _ : -");
    }
    if (runId == null) {
      throw new ProblemException(BAD_RUN_ID, "a parent run id needs a run id");
    }
    if (runId.equals(parentRunId)) {
      throw new ProblemException(BAD_RUN_ID, "run " + runId + " cannot be its own parent");
    }
  }

  /**
   * The headers a model request names its run with: {@code X-SBO-Run-Id},
   * and {@code X-SBO-Parent-Run-Id} when a parent is named (empty when
   * neither is). A header names a run, never a cap.
   *
   * @param runId the run, or null
   * @param parentRunId the parent run, or null
   * @throws ProblemException {@code bad_run_id} for an id outside
   *     {@code ^[A-Za-z0-9._:-]{1,128}$}, a parent without a run, or a run
   *     that is its own parent
   */
  public static Map<String, String> runHeaders(String runId, String parentRunId) {
    checkRunIds(runId, parentRunId);
    Map<String, String> out = new LinkedHashMap<>();
    if (runId != null) {
      out.put(RUN_ID_HEADER, runId);
    }
    if (parentRunId != null) {
      out.put(PARENT_RUN_ID_HEADER, parentRunId);
    }
    return out;
  }

  /** The limits counted. */
  public UsageLimits limits() {
    return limits;
  }

  /** The run id, or null. */
  public String runId() {
    return runId;
  }

  /** The parent run id, or null. */
  public String parentRunId() {
    return parentRunId;
  }

  /** Model requests counted so far. */
  public synchronized long requests() {
    return requests;
  }

  /** Tool calls counted so far. */
  public synchronized long toolCalls() {
    return toolCalls;
  }

  /** Tokens recorded so far. */
  public synchronized long tokens() {
    return tokens;
  }

  /** USD recorded so far. */
  public synchronized double usd() {
    return usd;
  }

  /** Seconds since this RunLimits was created. */
  public double elapsedSeconds() {
    return (nanoClock.getAsLong() - startedAt) / 1e9;
  }

  private void checkWallClock() {
    Double w = limits.wallClockSeconds();
    if (w != null && elapsedSeconds() >= w) {
      throw new UsageLimitExceededException(UsageLimitExceededException.WALL_CLOCK, "the run's wall-clock limit of " + Json.jsNumber(w) + "s has passed");
    }
  }

  /**
   * Check a model request before it is sent, in the order wall_clock,
   * iterations, tokens (recorded plus {@code estimatedTokens}), usd (recorded
   * spend at the limit), and count it when all pass.
   *
   * @throws UsageLimitExceededException naming the first limit that fails;
   *     the request is not counted
   */
  public synchronized void checkRequest(long estimatedTokens) {
    checkWallClock();
    Long it = limits.iterations();
    if (it != null && requests + 1 > it) {
      throw new UsageLimitExceededException(UsageLimitExceededException.ITERATIONS, "the run's limit of " + it + " model requests is reached");
    }
    Long tk = limits.tokens();
    if (tk != null && tokens + estimatedTokens > tk) {
      throw new UsageLimitExceededException(
          UsageLimitExceededException.TOKENS, "the run's token limit of " + tk + " would be passed (" + tokens + " used, " + estimatedTokens + " estimated)");
    }
    Double u = limits.usd();
    if (u != null && usd >= u) {
      throw new UsageLimitExceededException(UsageLimitExceededException.USD, "the run's spend limit of $" + Json.jsNumber(u) + " is reached");
    }
    requests++;
  }

  /** Add a response's usage. */
  public synchronized void record(long tokens, double usd) {
    this.tokens += tokens;
    this.usd += usd;
  }

  /**
   * Check a tool call before it runs (wall_clock, then tool_calls) and count
   * it when both pass.
   *
   * @throws UsageLimitExceededException naming the limit that fails; the
   *     call is not counted
   */
  public synchronized void checkToolCall() {
    checkWallClock();
    Long tc = limits.toolCalls();
    if (tc != null && toolCalls + 1 > tc) {
      throw new UsageLimitExceededException(UsageLimitExceededException.TOOL_CALLS, "the run's limit of " + tc + " tool calls is reached");
    }
    toolCalls++;
  }

  /** The run headers for this run ({@link #runHeaders(String, String)}); empty when it has no run id. */
  public Map<String, String> headers() {
    return runHeaders(runId, parentRunId);
  }

  /**
   * The body of {@code POST /v1/sdk/runs} that starts this run with the caps
   * the app declares (contract {@code run_start}): {@code service},
   * {@code run_id}, {@code parent_run_id} (left out when none) and
   * {@code caps}, which carries {@code requests} (from iterations),
   * {@code usd}, {@code tokens} and {@code wall_clock_seconds} (rounded up to
   * whole seconds), each only when the limit is set. Tool calls are never
   * sent.
   *
   * @throws ProblemException {@code bad_service} with no service,
   *     {@code bad_run_id} with no run id
   */
  public Map<String, Object> runStartBody(String service) {
    if (service == null || service.isBlank()) {
      throw new ProblemException(BAD_SERVICE, "a run start names the app's service");
    }
    if (runId == null) {
      throw new ProblemException(BAD_RUN_ID, "a run start needs a run id");
    }
    Map<String, Object> caps = new LinkedHashMap<>();
    if (limits.iterations() != null) {
      caps.put("requests", limits.iterations());
    }
    if (limits.usd() != null) {
      caps.put("usd", limits.usd());
    }
    if (limits.tokens() != null) {
      caps.put("tokens", limits.tokens());
    }
    if (limits.wallClockSeconds() != null) {
      caps.put("wall_clock_seconds", (long) Math.ceil(limits.wallClockSeconds()));
    }
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("service", service);
    body.put("run_id", runId);
    if (parentRunId != null) {
      body.put("parent_run_id", parentRunId);
    }
    body.put("caps", caps);
    return body;
  }

  @Override
  public String toString() {
    return "RunLimits{runId=" + runId + ", parentRunId=" + parentRunId + ", limits=" + limits + "}";
  }
}
