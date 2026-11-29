package app.superbased.sdk;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * App approvals (AI gateway competitive build-out, wave 3, lane
 * W3-APPROVALS; gap row C3): park a tool call for a named person to approve,
 * wait for the decision, and redeem it once, bound to the exact call.
 *
 * <ul>
 *   <li>{@link #request} parks any tool call ({@code POST /v1/sdk/approvals});
 *       no admission verdict is needed.
 *   <li>{@code admit} with {@link AdmitOptions.Builder#defer} parks an
 *       {@code ask} the organization routes to a person
 *       ({@link Verdict#code()} {@code approval_required}).
 *   <li>{@link #get} reads its state; {@link #waitFor} polls until it is
 *       decided or the time is up, and never throws.
 *   <li>{@link #consume} presents the call again and returns a
 *       {@link Verdict}: allowed exactly once, for exactly that call.
 * </ul>
 *
 * <p>Online only: the organization's {@code /v1/sdk/approvals} with the SDK
 * key, which never goes anywhere else. The organization's app approvals are
 * off by default; until an admin turns them on every call throws an
 * {@link ApprovalException} whose {@code code()} is {@code not_found}.
 */
public final class Approvals {
  /** The SDK control API's approvals collection. */
  public static final String APPROVALS_PATH = "/v1/sdk/approvals";
  /** The code of a deferred ask (HTTP 202). */
  public static final String APPROVAL_REQUIRED = "approval_required";
  /** The code of a second use of one approval (HTTP 409); {@link #consume} returns it as a verdict. */
  public static final String APPROVAL_ALREADY_USED = "approval_already_used";
  /** How long {@link #waitFor} waits between polls when the answer names no {@code retry_after_ms}. */
  public static final Duration DEFAULT_POLL = Duration.ofSeconds(5);
  /** {@link #waitFor}: still pending at the deadline. */
  public static final String TIMEOUT = "timeout";
  /** {@link #waitFor}: the organization answered 404 (an unknown id, or app approvals off). */
  public static final String NOT_FOUND = "not_found";
  /** {@link #waitFor}: any other failure. */
  public static final String ERROR = "error";

  private Approvals() {}

  /** How {@link #waitFor} waits between polls (tests replace it). */
  interface Sleeper {
    void sleep(Duration d) throws InterruptedException;
  }

  static volatile Sleeper sleeper = d -> TimeUnit.NANOSECONDS.sleep(d.toNanos());

  /**
   * An approvals call failed: {@link #status()} is the HTTP status (0: no
   * answer), {@link #code()} the control API's error code ({@code not_found}
   * while the organization's app approvals are off or for an unknown id,
   * {@code bad_request} for a malformed call or a reviewer not on the
   * organization's list) or a client reason.
   */
  public static final class ApprovalException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final int status;
    private final String code;
    private final PlanRefusalException planRefusal;

    ApprovalException(String what, int status, String code, String detail, PlanRefusalException planRefusal) {
      super(what + " failed: " + (status != 0 ? "HTTP " + status + " " : "") + code + (detail == null || detail.isEmpty() ? "" : ": " + detail), planRefusal);
      this.status = status;
      this.code = code;
      this.planRefusal = planRefusal;
    }

    public int status() {
      return status;
    }

    public String code() {
      return code;
    }

    /** The org's plan refusal behind this failure, or null. */
    public PlanRefusalException planRefusal() {
      return planRefusal;
    }
  }

  /**
   * Park a tool call for a person to approve ({@code POST /v1/sdk/approvals}),
   * with no admission verdict needed. Parking the same call again while it is
   * open returns the same approval.
   *
   * @return the approval ({@code pending})
   * @throws IllegalArgumentException without a tool, before any call
   * @throws ApprovalException when the call fails
   */
  public static Approval request(ApprovalCall call) {
    if (call == null || call.tool == null || call.tool.isBlank()) {
      throw new IllegalArgumentException("an approval request names the tool");
    }
    return approvalOf("request approval", send("request approval", "POST", APPROVALS_PATH, call.body(true)));
  }

  /**
   * An approval's state ({@code GET /v1/sdk/approvals/{id}}).
   *
   * @throws ApprovalException {@code not_found} for an unknown id, or when the call fails
   */
  public static Approval get(String id) {
    checkId(id);
    return approvalOf("get approval", send("get approval", "GET", APPROVALS_PATH + "/" + Http.escapeSegment(id), null));
  }

  /**
   * Poll an approval until a person decided it or {@code timeout} passed.
   * Between polls it waits the answer's {@code retry_after_ms} (default
   * {@link #DEFAULT_POLL}), never past the deadline. Never throws.
   *
   * @return the final status ({@code approved}, {@code denied},
   *     {@code expired}, ...), {@link #TIMEOUT} while still pending at the
   *     deadline, {@link #NOT_FOUND} for an unknown id (or approvals off), or
   *     {@link #ERROR} for any other failure
   */
  public static String waitFor(String id, Duration timeout) {
    try {
      long deadline = System.nanoTime() + Math.max(0, timeout == null ? 0 : timeout.toNanos());
      while (true) {
        Approval a;
        try {
          a = get(id);
        } catch (ApprovalException e) {
          return e.status() == 404 ? NOT_FOUND : ERROR;
        }
        if (!"pending".equals(a.status())) {
          return a.status();
        }
        long left = deadline - System.nanoTime();
        if (left <= 0) {
          return TIMEOUT;
        }
        Duration wait = a.retryAfterMs() > 0 ? Duration.ofMillis(a.retryAfterMs()) : DEFAULT_POLL;
        sleeper.sleep(wait.toNanos() > left ? Duration.ofNanos(left) : wait);
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return ERROR;
    } catch (RuntimeException e) {
      return ERROR;
    }
  }

  /**
   * Present the call again to redeem an approval ({@code POST
   * /v1/sdk/approvals/{id}/consume}) and get the organization's verdict:
   * allowed exactly once for the approved call; otherwise not allowed, with
   * {@link Verdict#approvalStatus()} {@code pending} (still waiting, or a
   * changed argument parked as a new approval with a new
   * {@link Verdict#approvalId()}), {@code denied} (the reviewer's note in
   * {@link Verdict#reason()}), {@code expired} or {@code invalidated} (the
   * policy changed). A second use is a verdict too: decision {@code deny},
   * code {@link #APPROVAL_ALREADY_USED}, status {@code consumed}.
   *
   * @throws ApprovalException for an unknown id, a malformed call or no answer
   */
  public static Verdict consume(String id, ApprovalCall call) {
    checkId(id);
    String what = "consume approval";
    ApprovalCall c = call == null ? ApprovalCall.builder().build() : call;
    Http.Response resp = send(what, "POST", APPROVALS_PATH + "/" + Http.escapeSegment(id) + "/consume", c.body(false));
    if (resp.status == 409 && APPROVAL_ALREADY_USED.equals(resp.errorCode())) {
      Map<String, Object> o = resp.object();
      Verdict v = new Verdict();
      v.allowed = false;
      v.decision = "deny";
      v.reason = o != null && o.get("message") instanceof String ? (String) o.get("message") : "";
      v.httpStatus = resp.status;
      v.code = APPROVAL_ALREADY_USED;
      v.approvalId = id;
      v.approvalStatus = "consumed";
      return v;
    }
    if (!resp.ok()) {
      throw failure(what, resp);
    }
    Map<String, Object> o = resp.object();
    if (o == null || !(o.get("allowed") instanceof Boolean)) {
      throw new ApprovalException(what, resp.status, "bad_response", "the answer is not a verdict", null);
    }
    Verdict v = Verdict.fromBody(o);
    v.httpStatus = resp.status;
    return v;
  }

  private static void checkId(String id) {
    if (id == null || id.isBlank()) {
      throw new IllegalArgumentException("name the approval (its id)");
    }
  }

  private static Http.Response send(String what, String method, String path, Object body) {
    Control.Side online = null;
    for (Control.Side s : Control.sides()) {
      if (Destination.ONLINE.equals(s.name)) {
        online = s;
        break;
      }
    }
    if (online == null) {
      throw new ApprovalException(what, 0, "no_target", "app approvals live on the organization: " + Control.unavailableReason(), null);
    }
    Http.Response resp = Http.request(method, Http.join(online.base, path, null), body, online.headers, online.timeout);
    PlanRefusalException refusal = resp.planRefusal();
    if (refusal != null) {
      PlanRefusalException.note(refusal, "");
    }
    return resp;
  }

  private static ApprovalException failure(String what, Http.Response resp) {
    if (resp.status == 0) {
      return new ApprovalException(what, 0, resp.timedOut ? "timeout" : "transport", resp.error, null);
    }
    String code = resp.errorCode().isEmpty() ? "http_" + resp.status : resp.errorCode();
    Map<String, Object> o = resp.object();
    String msg = o != null && o.get("message") instanceof String ? (String) o.get("message") : "";
    return new ApprovalException(what, resp.status, code, msg, resp.planRefusal());
  }

  private static Approval approvalOf(String what, Http.Response resp) {
    if (!resp.ok()) {
      throw failure(what, resp);
    }
    Approval a = Approval.fromMap(resp.body);
    if (a == null) {
      throw new ApprovalException(what, resp.status, "bad_response", "the answer is not an approval", null);
    }
    return a;
  }
}
