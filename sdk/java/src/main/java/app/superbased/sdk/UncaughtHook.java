package app.superbased.sdk;

import java.time.Duration;

/**
 * The uncaught-exception capture: the JVM's default uncaught exception
 * handler (sdk/contract collector-cases.json section uncaught). It queues one
 * record (scope {@code superbased.uncaught}, ERROR), flushes the logs
 * pipeline bounded by the shutdown timeout, then calls the handler that was
 * installed before it exactly once, or prints what the JVM prints when there
 * was none. init() twice installs it once; shutdown() puts the previous
 * handler back only when this one is still installed.
 */
final class UncaughtHook implements Thread.UncaughtExceptionHandler {
  static final UncaughtHook INSTANCE = new UncaughtHook();

  private static final ThreadLocal<Boolean> ACTIVE = new ThreadLocal<>();

  private volatile LogCollector collector;
  private volatile Duration flushTimeout = Settings.DEFAULT_SHUTDOWN_TIMEOUT;
  private volatile Thread.UncaughtExceptionHandler previous;

  private UncaughtHook() {}

  /** Install (once) and point at {@code c}. */
  static synchronized void install(LogCollector c, Duration flushTimeout) {
    INSTANCE.collector = c;
    INSTANCE.flushTimeout = flushTimeout == null ? Settings.DEFAULT_SHUTDOWN_TIMEOUT : flushTimeout;
    Thread.UncaughtExceptionHandler cur = Thread.getDefaultUncaughtExceptionHandler();
    if (cur == INSTANCE) {
      return;
    }
    INSTANCE.previous = cur;
    Thread.setDefaultUncaughtExceptionHandler(INSTANCE);
  }

  /**
   * Stop recording. The previous handler goes back only when ours is still
   * the installed one; otherwise ours stays in the app's chain and only
   * passes exceptions on.
   */
  static synchronized void uninstall() {
    INSTANCE.collector = null;
    if (Thread.getDefaultUncaughtExceptionHandler() == INSTANCE) {
      Thread.setDefaultUncaughtExceptionHandler(INSTANCE.previous);
      INSTANCE.previous = null;
    }
  }

  static boolean installed() {
    return Thread.getDefaultUncaughtExceptionHandler() == INSTANCE;
  }

  @Override
  public void uncaughtException(Thread t, Throwable e) {
    if (Boolean.TRUE.equals(ACTIVE.get())) {
      // A chain that loops back to us: behave as the JVM would.
      printDefault(t, e);
      return;
    }
    ACTIVE.set(Boolean.TRUE);
    try {
      LogCollector c = collector;
      if (c != null) {
        try {
          if (c.offerUncaught(e) == LogCollector.Outcome.QUEUED) {
            c.flush(flushTimeout);
          }
        } catch (RuntimeException | Error ignored) {
          // the app's crash path is never changed by the SDK
        }
      }
      Thread.UncaughtExceptionHandler prev = previous;
      if (prev != null) {
        prev.uncaughtException(t, e);
      } else {
        printDefault(t, e);
      }
    } finally {
      ACTIVE.remove();
    }
  }

  /** What ThreadGroup.uncaughtException prints when no handler is installed. */
  static void printDefault(Thread t, Throwable e) {
    System.err.print("Exception in thread \"" + t.getName() + "\" ");
    e.printStackTrace(System.err);
  }
}
