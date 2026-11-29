package app.superbased.sdk;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * An app approval's state as the organization answers it (lane W3-APPROVALS;
 * never content): {@link #status()} is {@code pending}, {@code approved},
 * {@code denied}, {@code expired}, {@code consumed} or {@code invalidated};
 * times are RFC 3339 text ("" when unset); {@link #retryAfterMs()} is how long
 * to wait before polling again while pending (0 otherwise). See
 * {@link Approvals}.
 */
public final class Approval {
  private final String id;
  private final String status;
  private final String expiresAt;
  private final String decidedAt;
  private final long retryAfterMs;

  private Approval(String id, String status, String expiresAt, String decidedAt, long retryAfterMs) {
    this.id = id;
    this.status = status;
    this.expiresAt = expiresAt;
    this.decidedAt = decidedAt;
    this.retryAfterMs = retryAfterMs;
  }

  /** An approval view ({@code {id, status, expires_at, decided_at, retry_after_ms}}) as an Approval, or null when it is not one. */
  @SuppressWarnings("unchecked")
  public static Approval fromMap(Object o) {
    if (!(o instanceof Map)) {
      return null;
    }
    Map<String, Object> m = (Map<String, Object>) o;
    if (!(m.get("id") instanceof String) || ((String) m.get("id")).isEmpty() || !(m.get("status") instanceof String)) {
      return null;
    }
    Object retry = m.get("retry_after_ms");
    return new Approval(
        (String) m.get("id"),
        (String) m.get("status"),
        str(m.get("expires_at")),
        str(m.get("decided_at")),
        retry instanceof Number ? ((Number) retry).longValue() : 0);
  }

  private static String str(Object v) {
    return v instanceof String ? (String) v : "";
  }

  public String id() {
    return id;
  }

  /** {@code pending}, {@code approved}, {@code denied}, {@code expired}, {@code consumed} or {@code invalidated}. */
  public String status() {
    return status;
  }

  /** When the approval expires (RFC 3339; "" when none). */
  public String expiresAt() {
    return expiresAt;
  }

  /** When a person decided it (RFC 3339; "" while undecided). */
  public String decidedAt() {
    return decidedAt;
  }

  /** While pending: how long to wait before polling again, in ms (0 otherwise). */
  public long retryAfterMs() {
    return retryAfterMs;
  }

  /** Every field by its wire name. */
  public Map<String, Object> toMap() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("id", id);
    m.put("status", status);
    m.put("expires_at", expiresAt);
    m.put("decided_at", decidedAt);
    m.put("retry_after_ms", retryAfterMs);
    return m;
  }

  @Override
  public String toString() {
    return "Approval{id=" + id + ", status=" + status + ", expiresAt=" + expiresAt + ", decidedAt=" + decidedAt + "}";
  }
}
