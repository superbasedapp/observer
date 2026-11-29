package app.superbased.sdk;

/**
 * A usage limit was reached in this process ({@link RunLimits}): the model
 * request or tool call was not counted and should not be made.
 * {@link #limit()} names the limit: {@code iterations}, {@code tool_calls},
 * {@code tokens}, {@code usd} or {@code wall_clock}.
 */
public class UsageLimitExceededException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  public static final String ITERATIONS = "iterations";
  public static final String TOOL_CALLS = "tool_calls";
  public static final String TOKENS = "tokens";
  public static final String USD = "usd";
  public static final String WALL_CLOCK = "wall_clock";

  private final String limit;

  UsageLimitExceededException(String limit, String message) {
    super(message);
    this.limit = limit;
  }

  /** The limit that was reached. */
  public String limit() {
    return limit;
  }
}
