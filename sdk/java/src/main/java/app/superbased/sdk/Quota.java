package app.superbased.sdk;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The customer governance API client (AI gateway wave 2, lane W2-BUDSCOPE).
 * {@link #get} reads one of your app's customers' or end users' remaining AI
 * gateway budget in every configured window and unit ({@code usd},
 * {@code tokens}, {@code requests}); {@link #usageLedger} pages that
 * subject's usage ledger, newest first (ids, times, amounts and units, no
 * content). Both read the organization's {@code /v1/sdk} API (the
 * {@code online} destination, with the SDK key) and nothing else: there is no
 * machine-side equivalent. Answers keep the wire field names.
 *
 * <p>The API is off until the organization's admin turns it on; until then
 * both throw {@link CustomerApiDisabledException}. An end user's id is sent to
 * the organization, which keys it the way the gateway does; the answer never
 * carries it back.
 */
public final class Quota {
  /** The largest page the organization serves. */
  public static final int MAX_USAGE_LEDGER_PAGE = 500;

  private Quota() {}

  /** Whose quota is read: exactly one of a customer and an end user. */
  public static final class Subject {
    final String key;
    final String value;

    private Subject(String key, String value) {
      this.key = key;
      this.value = value;
    }

    /** The verified tenant id the gateway scopes customer budgets by. */
    public static Subject customer(String id) {
      return new Subject("customer", requireId(id, "customer"));
    }

    /** Your app's end user. */
    public static Subject endUser(String id) {
      return new Subject("end_user", requireId(id, "endUser"));
    }

    private static String requireId(String id, String what) {
      String v = id == null ? "" : id.strip();
      if (v.isEmpty()) {
        throw new IllegalArgumentException(what + " must not be empty");
      }
      return v;
    }
  }

  /** The customer governance API could not answer (no online destination or key, transport, a server error). */
  public static class QuotaException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    QuotaException(String message) {
      super(message);
    }
  }

  /** The organization's customer governance API is off (the default). */
  public static final class CustomerApiDisabledException extends QuotaException {
    private static final long serialVersionUID = 1L;

    CustomerApiDisabledException() {
      super("the customer governance API is off for this organization");
    }
  }

  /** The subject's remaining AI gateway budget: {@code subject} and {@code windows[].limits[]}. */
  public static Map<String, Object> get(Subject subject) {
    return call("/v1/sdk/quota", query(subject));
  }

  /**
   * One page of the subject's usage ledger: {@code entries} and
   * {@code next_cursor} ("" means no more). {@code cursor} null or "" starts at
   * the newest; {@code limit} 0 is the server's default page, otherwise 1 to
   * {@link #MAX_USAGE_LEDGER_PAGE}.
   */
  public static Map<String, Object> usageLedger(Subject subject, String cursor, int limit) {
    if (limit < 0 || limit > MAX_USAGE_LEDGER_PAGE) {
      throw new IllegalArgumentException("limit must be 0 to " + MAX_USAGE_LEDGER_PAGE);
    }
    Map<String, Object> q = query(subject);
    if (limit > 0) {
      q.put("limit", limit);
    }
    if (cursor != null && !cursor.isEmpty()) {
      q.put("cursor", cursor);
    }
    return call("/v1/sdk/usage-ledger", q);
  }

  private static Map<String, Object> query(Subject subject) {
    if (subject == null) {
      throw new IllegalArgumentException("name a customer or an end user");
    }
    Map<String, Object> q = new LinkedHashMap<>();
    q.put(subject.key, subject.value);
    return q;
  }

  private static Map<String, Object> call(String path, Map<String, Object> query) {
    Control.Side online = null;
    for (Control.Side s : Control.sides()) {
      if (Destination.ONLINE.equals(s.name)) {
        online = s;
      }
    }
    if (online == null) {
      throw new QuotaException("customer quota unavailable: " + Control.unavailableReason());
    }
    Http.Response resp = Http.request("GET", Http.join(online.base, path, query), null, online.headers, online.timeout);
    if (resp.status == 200 && resp.object() != null) {
      return resp.object();
    }
    if (resp.status == 404 && "customer_api_disabled".equals(resp.errorCode())) {
      throw new CustomerApiDisabledException();
    }
    if (resp.status == 400) {
      throw new IllegalArgumentException(resp.describe());
    }
    throw new QuotaException("customer quota unavailable: " + resp.describe());
  }
}
