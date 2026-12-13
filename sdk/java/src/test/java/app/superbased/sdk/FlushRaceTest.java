package app.superbased.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.context.Context;
import io.opentelemetry.sdk.common.CompletableResultCode;
import io.opentelemetry.sdk.trace.ReadWriteSpan;
import io.opentelemetry.sdk.trace.ReadableSpan;
import io.opentelemetry.sdk.trace.SpanProcessor;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntFunction;
import org.junit.jupiter.api.Test;

/**
 * Export.flushBounded against a batch processor whose flush completes
 * before it has seen the spans ended since the previous flush (v1.49.2, the
 * carried gate's PlanRefusalTest flake: failed_exports=1, pending_spans=1
 * after the second 5 s flush). OpenTelemetry's BatchSpanProcessor worker
 * completes a flush request before it clears it, and a forceFlush() that
 * comes in between is handed that already completed request.
 */
class FlushRaceTest extends SdkTestBase {

  /** A processor whose n-th forceFlush (from 1) answers what the test says. */
  static final class Scripted implements SpanProcessor {
    final AtomicInteger calls = new AtomicInteger();
    final IntFunction<CompletableResultCode> answer;

    Scripted(IntFunction<CompletableResultCode> answer) {
      this.answer = answer;
    }

    @Override
    public void onStart(Context parentContext, ReadWriteSpan span) {}

    @Override
    public boolean isStartRequired() {
      return false;
    }

    @Override
    public void onEnd(ReadableSpan span) {}

    @Override
    public boolean isEndRequired() {
      return false;
    }

    @Override
    public CompletableResultCode forceFlush() {
      return answer.apply(calls.incrementAndGet());
    }
  }

  private static void handed(long n) {
    synchronized (Export.STATS) {
      Export.STATS.handedSpans += n;
    }
  }

  private static void exported(long n) {
    synchronized (Export.STATS) {
      Export.STATS.exportedSpans += n;
    }
  }

  @Test
  void a_flush_that_completed_before_it_saw_the_span_is_asked_for_again() {
    handed(1);
    Scripted p =
        new Scripted(
            n -> {
              if (n == 1) {
                return CompletableResultCode.ofSuccess(); // the earlier flush's completed request
              }
              exported(1);
              return CompletableResultCode.ofSuccess();
            });
    assertTrue(Export.flushBounded(p, Duration.ofSeconds(5)));
    assertEquals(2, p.calls.get());
    assertEquals(0L, Export.STATS.snapshot().get("pending_spans"));
    assertEquals(0L, Export.STATS.snapshot().get("failed_exports"));
  }

  @Test
  void a_failed_export_on_the_second_request_is_still_a_failed_flush() {
    handed(1);
    Scripted p =
        new Scripted(
            n -> {
              if (n == 1) {
                return CompletableResultCode.ofSuccess();
              }
              synchronized (Export.STATS) {
                Export.STATS.failedExports++;
                Export.STATS.droppedSpans++;
              }
              return CompletableResultCode.ofSuccess();
            });
    assertFalse(Export.flushBounded(p, Duration.ofSeconds(5)));
    assertEquals(2, p.calls.get());
  }

  @Test
  void a_span_handed_during_the_flush_does_not_ask_again() {
    Scripted p =
        new Scripted(
            n -> {
              handed(1); // the app ended a span while the flush ran
              return CompletableResultCode.ofSuccess();
            });
    assertFalse(Export.flushBounded(p, Duration.ofSeconds(5)));
    assertEquals(1, p.calls.get());
  }

  @Test
  void a_span_that_stays_pending_is_retried_only_until_the_timeout() {
    handed(1);
    Scripted p = new Scripted(n -> CompletableResultCode.ofSuccess());
    long start = System.nanoTime();
    assertFalse(Export.flushBounded(p, Duration.ofMillis(100)));
    long tookMs = (System.nanoTime() - start) / 1_000_000;
    assertTrue(p.calls.get() > 1, "calls " + p.calls.get());
    assertTrue(tookMs < 5_000, "took " + tookMs + " ms");
    // Every flush completed: nothing is written off as a timeout.
    assertEquals(0L, Export.STATS.snapshot().get("failed_exports"));
    assertEquals(1L, Export.STATS.snapshot().get("pending_spans"));
  }

  @Test
  void a_flush_that_never_completes_still_times_out() {
    handed(1);
    Scripted p = new Scripted(n -> new CompletableResultCode());
    assertFalse(Export.flushBounded(p, Duration.ofMillis(50)));
    assertEquals(1, p.calls.get());
    assertEquals(1L, Export.STATS.snapshot().get("failed_exports"));
    assertEquals(0L, Export.STATS.snapshot().get("pending_spans"));
  }

  @Test
  void a_timeout_too_long_for_nanoseconds_is_no_bound() {
    handed(1);
    Scripted p =
        new Scripted(
            n -> {
              exported(1);
              return CompletableResultCode.ofSuccess();
            });
    // toNanos() throws above about 292 years; the flush must still run.
    assertTrue(Export.flushBounded(p, Duration.ofDays(365L * 300)));
    handed(1);
    assertTrue(Export.flushBounded(p, ChronoUnit.FOREVER.getDuration()));
    assertEquals(2, p.calls.get());
    assertEquals(0L, Export.STATS.snapshot().get("pending_spans"));
    assertEquals(Long.MAX_VALUE, Export.budgetNanos(Duration.ofDays(365L * 300)));
    assertEquals(0L, Export.budgetNanos(Duration.ofDays(-365L * 300)));
    assertEquals(0L, Export.budgetNanos(Duration.ofMillis(-1)));
    assertEquals(5_000_000L, Export.budgetNanos(Duration.ofMillis(5)));
  }

  @Test
  void a_flush_with_nothing_pending_asks_once() {
    Scripted p = new Scripted(n -> CompletableResultCode.ofSuccess());
    assertTrue(Export.flushBounded(p, Duration.ofSeconds(5)));
    assertEquals(1, p.calls.get());
  }
}
