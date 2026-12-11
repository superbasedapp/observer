package app.superbased.sdk;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.logging.Level;
import java.util.regex.Pattern;

/**
 * The AI Apps governance seam on the SDK side (contract
 * docs/plans/ai-apps-seam-build-contract-2026-12-02.md sections 2.2, 2.3, 2.5
 * and 2.7): the {@code admissionRoute} setting, verification of a signed
 * policy pull (pinned key, ETag), the deterministic v1 subset evaluated
 * in-process, the capability tokens that refuse a body this SDK cannot run,
 * and the token-cap lease client. Python, TypeScript and Go hold the same
 * rules; all four are tested against sdk/contract/verdict-cases.json,
 * admission-route-cases.json and policy-verify-cases.json.
 *
 * <p>Every refusal or unavailable message says why, the next step and where
 * (operator decision D8).
 */
final class Seam {
  private Seam() {}

  // --- routes (2.7) ------------------------------------------------------------------------

  static final String IN_SDK = "in-sdk";
  static final String ORG = "org";
  static final String EDGE = "edge";
  static final String BOTH = "both";
  static final String NONE = "none";
  static final List<String> ROUTES = List.of(IN_SDK, ORG, EDGE, BOTH);

  static final String SRC_ARGUMENT = "argument";
  static final String SRC_ENV = "env";
  static final String SRC_SDK_FILE = "sdk_file";
  static final String SRC_LEGACY = "legacy_destination";
  static final String SRC_DEFAULT = "default";

  static final String ENV_ROUTE = "SUPERBASED_ADMISSION_ROUTE";
  static final String ENV_PIN = "SUPERBASED_POLICY_KEY_PIN";
  static final String ENV_ORG_ID = "SUPERBASED_ORG_ID";
  /**
   * The app an SDK key given by argument or environment is bound to (the SDK-held file's service
   * and environment_id lines otherwise).
   */
  static final String ENV_BOUND_SERVICE = "SUPERBASED_BOUND_SERVICE";

  static final String ENV_BOUND_ENVIRONMENT_ID = "SUPERBASED_BOUND_ENVIRONMENT_ID";

  static final String DOCS_ROUTE = "https://superbased.app/docs/sdk#admission-route";
  static final String DOCS_POLICY = "https://superbased.app/docs/sdk#in-sdk-policy";

  static final String ATTR_ROUTE = Keys.ADMISSION_ROUTE;
  static final String ATTR_ROUTE_SOURCE = Keys.ADMISSION_ROUTE_SOURCE;
  static final String ATTR_POLICY_VERSION = Keys.ADMISSION_POLICY_VERSION;

  /** No admission route is set: no check was made and nothing was called. */
  static final String ROUTE_NOT_CONFIGURED = "route_not_configured";

  static final String ROUTE_NONE_REASON =
      "admission is not configured: run superbased-sdk setup or set SUPERBASED_ADMISSION_ROUTE";
  static final String ROUTE_ORG_MISSING =
      "admission goes to the organization, but the gateway address or SDK key is missing: run superbased-sdk setup, or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY";
  static final String NO_PIN_WARNING =
      "superbased: in-SDK checks need the organization's key: run superbased-sdk setup again";
  /**
   * P3 (operator, 2026-12-02): a credential file with a pin and no org_id (an older file) never
   * pulls a policy unbound; D8: why, the command, the link.
   */
  static final String NO_ORG_ID_WARNING =
      "superbased: in-SDK checks need the organization id, and this SDK credential file has none (it predates in-SDK policy); requests are checked by the organization instead. Re-run setup: superbased-sdk setup; see "
          + DOCS_POLICY;

  /**
   * Finding L1a: the signed policy is checked against the app the key is bound to, so with none
   * known the pull is refused, never verified against the server's unsigned answer alone; D8:
   * why, the command, the link.
   */
  static final String NO_SERVICE_WARNING =
      "superbased: in-SDK checks need the app this SDK key is bound to, and none is known (the SDK credential file predates key binding, and SUPERBASED_BOUND_SERVICE is not set); requests are checked by the organization instead. Re-run setup: superbased-sdk setup; see "
          + DOCS_POLICY;

  /**
   * The warning for an in-SDK route missing its pin, org id or bound service ("" when all are
   * set). Any missing, the policy pull refuses (no_pin) and requests go to the organization: the
   * binding check is never skipped.
   */
  static String seamCredentialWarning(String pin, String orgId, String service) {
    if (pin.isEmpty()) {
      return NO_PIN_WARNING;
    }
    if (orgId.isEmpty()) {
      return NO_ORG_ID_WARNING;
    }
    if (goTrimSpace(service == null ? "" : service).isEmpty()) {
      return NO_SERVICE_WARNING;
    }
    return "";
  }
  static final String KEY_CHANGED_WARNING =
      "superbased: the organization's signing key changed: re-run superbased-sdk setup to trust the new key";
  static final String LEASE_EXPIRED_REASON =
      "the app's token budget could not be confirmed with the organization (lease expired)";
  static final String CAP_EXHAUSTED_REASON =
      "the app's token budget is used up for this period; raise the cap on the organization's Limits page or wait for the next window";

  /** An admission route value that is not a route: init fails (no fallback). */
  static final class RouteException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;

    RouteException(String msg) {
      super(msg);
    }
  }

  private static final Map<String, Object[]> LEGACY = new LinkedHashMap<>();

  static {
    LEGACY.put(Destination.ONLINE, new Object[] {ORG, List.of("argument", "env", "sdk_file", "inferred")});
    LEGACY.put(Destination.LOCAL, new Object[] {EDGE, List.of("argument", "env", "sdk_file")});
    LEGACY.put(Destination.BOTH, new Object[] {BOTH, List.of("argument", "env", "sdk_file")});
  }

  /** The contract 2.7 resolution table: {route, route_source}. */
  @SuppressWarnings("unchecked")
  static String[] resolveRoute(
      String argument, String envValue, String sdkFileValue, String destination, String destinationSource) {
    String[][] rows = {
      {argument, SRC_ARGUMENT, "InitOptions.admissionRoute"},
      {envValue, SRC_ENV, ENV_ROUTE},
      {sdkFileValue, SRC_SDK_FILE, "the SDK-held file's admission_route= line"},
    };
    for (String[] row : rows) {
      String v = goTrimSpace(row[0] == null ? "" : row[0]).toLowerCase(Locale.ROOT);
      if (v.isEmpty()) {
        continue;
      }
      if (!ROUTES.contains(v)) {
        throw new RouteException(
            row[2]
                + " is \""
                + row[0]
                + "\", which is not an admission route: set it to one of "
                + String.join(", ", ROUTES)
                + " (run superbased-sdk setup to write it for you); see "
                + DOCS_ROUTE);
      }
      return new String[] {v, row[1]};
    }
    Object[] legacy = LEGACY.get(destination == null ? "" : destination.strip().toLowerCase(Locale.ROOT));
    if (legacy != null && ((List<String>) legacy[1]).contains(destinationSource)) {
      return new String[] {(String) legacy[0], SRC_LEGACY};
    }
    return new String[] {NONE, SRC_DEFAULT};
  }

  /** The init log line (contract 2.7, exact text). */
  static String announceLine(String route, String source, long policyVersion) {
    return "superbased: admission route " + route + " (" + source + ")" + (policyVersion > 0 ? " - policy v" + policyVersion : "");
  }

  /** The warning that the organization published a newer policy. */
  static String staleLine(long applied, long published) {
    return "superbased: admission policy v" + applied + " applied, the organization published v" + published;
  }

  // --- Go-compatible text ------------------------------------------------------------------

  /** Go's unicode.IsSpace, which the org engine trims with. */
  static boolean goSpace(int c) {
    switch (c) {
      case '\t':
      case '\n':
      case 0x0B:
      case '\f':
      case '\r':
      case ' ':
      case 0x85:
      case 0xA0:
      case 0x1680:
      case 0x2028:
      case 0x2029:
      case 0x202F:
      case 0x205F:
      case 0x3000:
        return true;
      default:
        return c >= 0x2000 && c <= 0x200A;
    }
  }

  /** Go's strings.TrimSpace. */
  static String goTrimSpace(String s) {
    if (s == null) {
      return "";
    }
    int i = 0;
    int j = s.length();
    while (i < j && goSpace(s.charAt(i))) {
      i++;
    }
    while (j > i && goSpace(s.charAt(j - 1))) {
      j--;
    }
    return s.substring(i, j);
  }

  static int utf8Len(String s) {
    return s.getBytes(StandardCharsets.UTF_8).length;
  }

  // --- strict decode and capability tokens (2.5) -----------------------------------------------

  /** A body field this SDK does not know, or of the wrong type. */
  static final class UnknownField extends RuntimeException {
    private static final long serialVersionUID = 1L;

    UnknownField(String msg) {
      super(msg);
    }
  }

  private static final Map<String, String> TOP = kinds(
      "mode:str strict:bool scope:str secret_remote_judge:str judge_chunk_bytes:int judge_chunk_overlap_bytes:int"
          + " prefilter:obj criteria:list normalize:bool scan_tool_results:bool applies_to:obj heuristics:str"
          + " order:list chain:bool allow:obj rate:obj");
  private static final Map<String, String> PREFILTER = kinds("allow:list deny:list max_message_bytes:int");
  private static final Map<String, String> CRITERION = kinds(
      "id:str type:str name:str definition:str topics:list decision:str severity:str fail_mode:str"
          + " timeout_ms:int categories:list action:str");
  private static final Map<String, String> SELECTOR = kinds("services:list keys:list models:list tags:list");
  private static final Map<String, String> ALLOW = kinds("models:list providers:list");
  private static final Map<String, String> RATE = kinds("per_instance:obj");
  private static final Map<String, String> PER_INSTANCE = kinds("requests:int window_seconds:int");

  private static Map<String, String> kinds(String spec) {
    Map<String, String> m = new LinkedHashMap<>();
    for (String p : spec.split(" ")) {
      String[] kv = p.split(":");
      m.put(kv[0], kv[1]);
    }
    return Collections.unmodifiableMap(m);
  }

  private static boolean intLike(Object v) {
    if (v instanceof Long || v instanceof Integer) {
      return true;
    }
    if (v instanceof Double) {
      double d = (Double) v;
      return d == Math.rint(d) && !Double.isInfinite(d) && Math.abs(d) < 9.007199254740992E15;
    }
    return false;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> check(Object obj, Map<String, String> schema, String where) {
    if (obj == null) {
      return Map.of();
    }
    if (!(obj instanceof Map)) {
      throw new UnknownField(where + " is not an object");
    }
    Map<String, Object> m = (Map<String, Object>) obj;
    for (Map.Entry<String, Object> e : m.entrySet()) {
      String t = schema.get(e.getKey());
      if (t == null) {
        throw new UnknownField(where + "." + e.getKey() + " is not a known field");
      }
      Object v = e.getValue();
      if (v == null) {
        continue;
      }
      boolean ok;
      switch (t) {
        case "str":
          ok = v instanceof String;
          break;
        case "bool":
          ok = v instanceof Boolean;
          break;
        case "int":
          ok = intLike(v);
          break;
        case "list":
          ok = v instanceof List;
          break;
        default:
          ok = v instanceof Map;
      }
      if (!ok) {
        throw new UnknownField(where + "." + e.getKey() + " has the wrong type");
      }
    }
    return m;
  }

  /** Decode an admission.input body strictly: any key outside BodyV1 is unknown_field. */
  @SuppressWarnings("unchecked")
  static Map<String, Object> decodeBody(String raw) {
    Object parsed;
    try {
      parsed = Json.parse(raw);
    } catch (RuntimeException e) {
      throw new UnknownField("the policy body is not JSON (" + e.getMessage() + ")");
    }
    if (parsed == null) {
      throw new UnknownField("the policy body is null");
    }
    Map<String, Object> b = check(parsed, TOP, "policy");
    check(b.get("prefilter"), PREFILTER, "prefilter");
    Object crits = b.get("criteria");
    if (crits instanceof List) {
      int i = 0;
      for (Object c : (List<Object>) crits) {
        if (c == null) {
          throw new UnknownField("criteria[" + i + "] is null");
        }
        check(c, CRITERION, "criteria[" + i + "]");
        i++;
      }
    }
    check(b.get("applies_to"), SELECTOR, "applies_to");
    check(b.get("allow"), ALLOW, "allow");
    Map<String, Object> rate = check(b.get("rate"), RATE, "rate");
    check(rate.get("per_instance"), PER_INSTANCE, "rate.per_instance");
    return b;
  }

  static final String CAP_V1 = "sdk.admission.v1";
  static final String CAP_ALLOWLIST_RATE = "admission.allowlist_rate";
  static final String CAP_JUDGE = "judge";
  static final String CAP_UNKNOWN = "sdk.admission.unknown";

  /** What this SDK runs in-process. */
  static final List<String> ADVERTISED = List.of(CAP_ALLOWLIST_RATE, CAP_V1);

  static final List<String> KNOWN_CRITERION_TYPES =
      List.of("custom", "denied_topics", "external", "jailbreak", "pii", "secrets", "valid_use_case");

  /** One declarative row of admission-sdk-capabilities.json. */
  static final class CapRow {
    final String token;
    final String when;
    final List<String> args;

    CapRow(String token, String when, String... args) {
      this.token = token;
      this.when = when;
      this.args = List.of(args);
    }
  }

  static final List<CapRow> CAP_ROWS = List.of(
      new CapRow(CAP_V1, "always"),
      new CapRow(CAP_ALLOWLIST_RATE, "field_set", "allow", "rate"),
      new CapRow(CAP_JUDGE, "criterion_type", "valid_use_case", "custom"),
      new CapRow(CAP_JUDGE, "secret_remote_judge_on"),
      new CapRow(CAP_JUDGE, "criterion_field_set", "fail_mode", "timeout_ms"),
      new CapRow("sdk.admission.denied_topics", "criterion_type", "denied_topics"),
      new CapRow("sdk.admission.jailbreak", "criterion_type", "jailbreak"),
      new CapRow("sdk.admission.jailbreak", "field_set", "heuristics"),
      new CapRow("sdk.admission.pii", "criterion_type", "pii"),
      new CapRow("sdk.admission.secrets", "criterion_type", "secrets"),
      new CapRow(CAP_UNKNOWN, "detector_fields_on_other_type"),
      new CapRow("sdk.admission.external", "criterion_type", "external"),
      new CapRow("sdk.admission.prefilter_regex", "prefilter_field_set", "allow", "deny"),
      new CapRow("sdk.admission.normalize", "field_set", "normalize"),
      new CapRow("sdk.admission.tool_results", "field_set", "scan_tool_results"),
      new CapRow("sdk.admission.order", "field_set", "order", "chain"),
      new CapRow(CAP_UNKNOWN, "criterion_type_unknown"));

  /** Go's "field set" (omitempty non-zero): a present object, a non-empty list or string, true, non-zero. */
  @SuppressWarnings("unchecked")
  static boolean isSet(Object v) {
    if (v == null || Boolean.FALSE.equals(v)) {
      return false;
    }
    if (v instanceof Number) {
      return ((Number) v).doubleValue() != 0;
    }
    if (v instanceof String) {
      return !((String) v).isEmpty();
    }
    if (v instanceof List) {
      return !((List<Object>) v).isEmpty();
    }
    return true;
  }

  /** A field Go reads as a pointer: present (even empty) and not null. */
  private static boolean present(Map<String, Object> m, String k) {
    return m.get(k) != null;
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> criteria(Map<String, Object> body) {
    List<Map<String, Object>> out = new ArrayList<>();
    Object c = body.get("criteria");
    if (c instanceof List) {
      for (Object x : (List<Object>) c) {
        if (x instanceof Map) {
          out.add((Map<String, Object>) x);
        }
      }
    }
    return out;
  }

  private static String str(Object v) {
    return v instanceof String ? (String) v : "";
  }

  /** The SDK capability tokens a body needs, sorted. */
  @SuppressWarnings("unchecked")
  static List<String> requiredCaps(Map<String, Object> body) {
    List<Map<String, Object>> crits = criteria(body);
    Object p = body.get("prefilter");
    Map<String, Object> pre = p instanceof Map ? (Map<String, Object>) p : Map.of();
    Set<String> out = new TreeSet<>();
    for (CapRow r : CAP_ROWS) {
      boolean hit = false;
      switch (r.when) {
        case "always":
          hit = true;
          break;
        case "field_set":
          for (String k : r.args) {
            // allow and rate are pointers in Go: present is set.
            hit = hit || (k.equals("allow") || k.equals("rate") ? present(body, k) : isSet(body.get(k)));
          }
          break;
        case "secret_remote_judge_on":
          {
            String s = goTrimSpace(str(body.get("secret_remote_judge"))).toLowerCase(Locale.ROOT);
            hit = !s.isEmpty() && !s.equals("allow");
          }
          break;
        case "prefilter_field_set":
          for (String k : r.args) {
            hit = hit || isSet(pre.get(k));
          }
          break;
        case "criterion_type":
          for (Map<String, Object> c : crits) {
            hit = hit || r.args.contains(goTrimSpace(str(c.get("type"))));
          }
          break;
        case "criterion_field_set":
          for (Map<String, Object> c : crits) {
            for (String k : r.args) {
              hit = hit || isSet(c.get(k));
            }
          }
          break;
        case "criterion_type_unknown":
          for (Map<String, Object> c : crits) {
            hit = hit || !KNOWN_CRITERION_TYPES.contains(goTrimSpace(str(c.get("type"))));
          }
          break;
        case "detector_fields_on_other_type":
          for (Map<String, Object> c : crits) {
            String t = goTrimSpace(str(c.get("type")));
            hit = hit || (!t.equals("pii") && !t.equals("secrets") && (isSet(c.get("categories")) || isSet(c.get("action"))));
          }
          break;
        default:
          break;
      }
      if (hit) {
        out.add(r.token);
      }
    }
    return new ArrayList<>(out);
  }

  /** What this SDK does with a body: local, route_to_org or refuse_policy. */
  static final class PolicyPlan {
    String outcome;
    String rejectCode = "";
    List<String> missing = List.of();
    Map<String, Object> body;
  }

  static PolicyPlan planFor(String raw, List<String> advertised) {
    PolicyPlan p = new PolicyPlan();
    Map<String, Object> body;
    try {
      body = decodeBody(raw);
    } catch (UnknownField e) {
      p.outcome = "refuse_policy";
      p.rejectCode = "unknown_field";
      return p;
    }
    p.body = body;
    Set<String> adv = new TreeSet<>(advertised);
    adv.add(CAP_JUDGE);
    List<String> req = requiredCaps(body);
    List<String> missing = new ArrayList<>();
    for (String t : req) {
      if (!adv.contains(t)) {
        missing.add(t);
      }
    }
    if (!missing.isEmpty()) {
      p.outcome = "refuse_policy";
      p.rejectCode = missing.contains(CAP_UNKNOWN) ? "unknown_field" : "capability_mismatch";
      p.missing = Collections.unmodifiableList(missing);
      return p;
    }
    p.outcome = req.contains(CAP_JUDGE) ? "route_to_org" : "local";
    return p;
  }

  static String refusalMessage(String code, List<String> missing) {
    String why =
        "unknown_field".equals(code)
            ? "the organization's AI app policy uses a field this SDK version does not know"
            : "the organization's AI app policy uses checks this SDK cannot run in-process (" + String.join(", ", missing) + ")";
    return "superbased: "
        + why
        + "; requests are checked by the organization instead. Upgrade the superbased SDK, or set admission_route=org to make that explicit; see "
        + DOCS_POLICY;
  }

  // --- local evaluation (2.5) ---------------------------------------------------------------------

  /** The request subject a local check reads. */
  static final class Request {
    String text = "";
    String service = "";
    String keyId = "";
    String model = "";
    List<String> models = List.of();
    String provider = "";
    List<String> tags = List.of();
  }

  /** A local verdict. */
  static final class LocalVerdict {
    boolean allowed;
    String decision = "";
    String severity = "";
    String criterion = "";
    String reason = "";
    String degraded = "";
    String mode = "";
    long retryAfterMs;
  }

  static String parseMode(Object s) {
    String v = goTrimSpace(str(s)).toLowerCase(Locale.ROOT);
    if (v.equals("off") || v.equals("disabled")) {
      return "off";
    }
    if (v.equals("enforce")) {
      return "enforce";
    }
    return "observe";
  }

  @SuppressWarnings("unchecked")
  private static List<String> strings(Object v) {
    List<String> out = new ArrayList<>();
    if (v instanceof List) {
      for (Object x : (List<Object>) v) {
        out.add(x == null ? "" : String.valueOf(x));
      }
    }
    return out;
  }

  private static boolean one(List<String> list, String v) {
    v = goTrimSpace(v);
    if (list.isEmpty() || v.isEmpty()) {
      return true;
    }
    for (String x : list) {
      String t = goTrimSpace(x);
      if (t.equals("*") || t.equalsIgnoreCase(v)) {
        return true;
      }
    }
    return false;
  }

  static boolean selectorApplies(Map<String, Object> sel, Request r) {
    if (sel == null) {
      return true;
    }
    List<String> selModels = strings(sel.get("models"));
    boolean models = one(selModels, r.model);
    for (String m : r.models) {
      if (models) {
        break;
      }
      if (!goTrimSpace(m).isEmpty()) {
        models = one(selModels, m);
      }
    }
    if (!one(strings(sel.get("services")), r.service) || !one(strings(sel.get("keys")), r.keyId) || !models) {
      return false;
    }
    List<String> ts = strings(sel.get("tags"));
    if (ts.isEmpty() || r.tags.isEmpty()) {
      return true;
    }
    for (String t : r.tags) {
      if (one(ts, t)) {
        return true;
      }
    }
    return false;
  }

  static boolean allowMatch(List<String> list, String v) {
    v = goTrimSpace(v).toLowerCase(Locale.ROOT);
    if (v.isEmpty()) {
      return false;
    }
    for (String e : list) {
      String x = goTrimSpace(e).toLowerCase(Locale.ROOT);
      if (x.endsWith("*") ? v.startsWith(x.substring(0, x.length() - 1)) : x.equals(v)) {
        return true;
      }
    }
    return false;
  }

  /** rate.per_instance: a token bucket per running process. */
  static final class RateBucket {
    private final LongSupplier clockMillis;
    private boolean init;
    private double tokens;
    private long at;
    private String shape = "";

    RateBucket() {
      this(System::currentTimeMillis);
    }

    RateBucket(LongSupplier clockMillis) {
      this.clockMillis = clockMillis;
    }

    /** 0 when a token was taken, else retry_after_ms. */
    synchronized long take(long requests, long windowSeconds) {
      // The node engine's InstanceRateLimiter + RateResult; no requests or no window admits.
      if (requests <= 0 || windowSeconds <= 0) {
        return 0;
      }
      long now = clockMillis.getAsLong();
      double rate = (double) requests / (double) windowSeconds;
      String s = requests + "/" + windowSeconds;
      if (!init || !shape.equals(s)) {
        init = true;
        tokens = requests;
        shape = s;
      } else {
        tokens = Math.min((double) requests, tokens + ((now - at) / 1000.0) * rate);
      }
      at = now;
      if (tokens >= 1) {
        tokens -= 1;
        return 0;
      }
      // The wait truncated to nanoseconds, rounded up to milliseconds, at least 1.
      long waitNs = (long) ((1 - tokens) / rate * 1e9);
      return Math.max(1, (long) Math.ceil(waitNs / 1e6));
    }
  }

  private static long asLong(Object v) {
    return v instanceof Number ? ((Number) v).longValue() : 0;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> obj(Object v) {
    return v instanceof Map ? (Map<String, Object>) v : null;
  }

  static LocalVerdict evaluate(Map<String, Object> body, Request r, RateBucket bucket) {
    String mode = parseMode(body.get("mode"));
    Function<String[], LocalVerdict> done =
        a -> {
          LocalVerdict v = new LocalVerdict();
          v.decision = a[0];
          v.severity = a[1];
          v.criterion = a.length > 2 ? a[2] : "";
          v.reason = a.length > 3 ? a[3] : "";
          v.degraded = a.length > 4 ? a[4] : "";
          v.mode = mode;
          v.allowed = !mode.equals("enforce") || v.decision.equals("allow") || v.decision.equals("flag");
          return v;
        };
    if (mode.equals("off")) {
      return done.apply(new String[] {"allow", "info"});
    }
    if (!selectorApplies(obj(body.get("applies_to")), r)) {
      return done.apply(new String[] {"allow", "info", "", "policy does not apply to this request (applies_to)"});
    }
    Map<String, Object> allow = obj(body.get("allow"));
    if (allow != null) {
      List<String> am = strings(allow.get("models"));
      if (!am.isEmpty()) {
        // Every model the call may run on must be allowed; naming none is a deny.
        List<String> named = new ArrayList<>();
        named.add(r.model);
        named.addAll(r.models);
        named.removeIf(m -> goTrimSpace(m).isEmpty());
        if (named.isEmpty()) {
          // Naming none has its own reason (E2E-13), an end user's text: it names
          // no developer step; the dashboard says to pass the model to admit().
          return done.apply(new String[] {"deny", "warn", "allow.model", "This request named no model, and this app allows only listed models."});
        }
        boolean ok = true;
        for (String m : named) {
          ok = ok && allowMatch(am, m);
        }
        if (!ok) {
          return done.apply(new String[] {"deny", "warn", "allow.model", "This model is not allowed for this app."});
        }
      }
      List<String> ap = strings(allow.get("providers"));
      if (!ap.isEmpty() && !allowMatch(ap, r.provider)) {
        return done.apply(new String[] {"deny", "warn", "allow.provider", "This provider is not allowed for this app."});
      }
    }
    String text = goTrimSpace(r.text);
    Map<String, Object> pre = obj(body.get("prefilter"));
    long limit = pre == null ? 0 : asLong(pre.get("max_message_bytes"));
    if (limit > 0 && utf8Len(text) > limit) {
      return done.apply(
          new String[] {"deny", "warn", "prefilter.length", "Request exceeds the maximum allowed length.", "prefiltered"});
    }
    // rate.per_instance last, and only for a request nothing refused: a
    // refused request never draws from the bucket (the node engine's order).
    Map<String, Object> rate = obj(body.get("rate"));
    Map<String, Object> per = rate == null ? null : obj(rate.get("per_instance"));
    if (per != null && bucket != null) {
      long retry = bucket.take(asLong(per.get("requests")), asLong(per.get("window_seconds")));
      if (retry > 0) {
        LocalVerdict v =
            done.apply(new String[] {"deny", "warn", "rate.instance", "Too many requests from this app instance; retry shortly."});
        v.retryAfterMs = retry;
        return v;
      }
    }
    return done.apply(new String[] {"allow", "info", "", "", text.isEmpty() ? "empty-text" : ""});
  }

  // --- policy verification (2.2) ----------------------------------------------------------------

  private static final Pattern CAP_GRAMMAR = Pattern.compile("^[a-z][a-z0-9_.]{0,63}$");
  private static final byte[] SPKI_ED25519 = {
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
  };

  static byte[] b64url(String s) {
    try {
      return Base64.getUrlDecoder().decode(s.replace("=", ""));
    } catch (IllegalArgumentException e) {
      return new byte[0];
    }
  }

  private static void lp(ByteArrayOutputStream out, String s) {
    byte[] b = s.getBytes(StandardCharsets.UTF_8);
    out.writeBytes(ByteBuffer.allocate(8).putLong(b.length).array());
    out.writeBytes(b);
  }

  private static String numberText(Object v) {
    return Long.toString(asLong(v));
  }

  /** The signed message: v2 (bound) when {@code binding} is non-null, else v1. */
  static byte[] signingMessage(Map<String, Object> r, Map<String, Object> binding) {
    List<String> caps = strings(r.get("required_capabilities"));
    for (String c : caps) {
      if (!CAP_GRAMMAR.matcher(c).matches()) {
        throw new IllegalArgumentException("capability " + c + " fails the grammar");
      }
    }
    List<String> norm = new ArrayList<>(new TreeSet<>(caps));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes((binding != null ? "sbo-policy-resource-v2" : "sbo-policy-resource-v1").getBytes(StandardCharsets.UTF_8));
    for (String f :
        new String[] {
          str(r.get("id")),
          numberText(r.get("version")),
          str(r.get("family")),
          str(r.get("compiler_version")),
          str(r.get("body_hash")),
          str(r.get("selectors_json")),
          String.valueOf(norm.size())
        }) {
      lp(out, f);
    }
    for (String c : norm) {
      lp(out, c);
    }
    if (binding != null) {
      lp(out, str(binding.get("org_id")));
      lp(out, str(binding.get("subject")));
      lp(out, str(binding.get("target")));
    }
    return out.toByteArray();
  }

  static String sdkAppSubject(String service, String env) {
    return "sdk-app:" + goTrimSpace(service).toLowerCase(Locale.ROOT) + "|" + goTrimSpace(env);
  }

  static String sha256Hex(byte[] b) {
    try {
      return Util.hex(java.security.MessageDigest.getInstance("SHA-256").digest(b));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Tests set this to run every verification through {@link Ed25519Go}. */
  static volatile boolean forceGoEd25519;

  /**
   * Ed25519 verification with Go's {@code crypto/ed25519.Verify} outcomes (finding L2): the JDK's,
   * except for a public key encoding the JDK refuses and Go decodes, which {@link Ed25519Go}
   * verifies.
   */
  static boolean ed25519Verify(byte[] pub, byte[] msg, byte[] sig) {
    if (pub.length != 32 || sig.length != 64) {
      return false;
    }
    if (forceGoEd25519 || !Ed25519Go.jdkDecodesLikeGo(pub)) {
      return Ed25519Go.verify(pub, msg, sig);
    }
    try {
      byte[] der = Arrays.copyOf(SPKI_ED25519, SPKI_ED25519.length + 32);
      System.arraycopy(pub, 0, der, SPKI_ED25519.length, 32);
      PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));
      Signature v = Signature.getInstance("Ed25519");
      v.initVerify(key);
      v.update(msg);
      return v.verify(sig);
    } catch (java.security.GeneralSecurityException | RuntimeException e) {
      return false;
    }
  }

  /** The held state for a subject: the last accepted version and its content digest. */
  static final class Last {
    final long version;
    final String digest;

    Last(long version, String digest) {
      this.version = version;
      this.digest = digest;
    }
  }

  /** The result of verifying one pull. */
  static final class PolicyCheck {
    String status = "";
    String rejectCode = "";
    List<String> missing = List.of();
    long version;
    String digest = "";
    boolean judged;
    Map<String, Object> body;
    /**
     * The verified bound service (accepted only): the applies_to subject of every local check
     * (finding M1), never the app's own service.name.
     */
    String service = "";
  }

  /**
   * What the SDK holds from setup for a policy pull: the pinned key hash, the organization and the
   * app the key is bound to. The signed binding is compared with these, never with the unsigned
   * answer alone.
   */
  static final class Held {
    final String pin;
    final String orgId;
    final String service;
    final String environmentId;

    Held(String pin, String orgId, String service, String environmentId) {
      this.pin = pin == null ? "" : pin;
      this.orgId = orgId == null ? "" : orgId;
      this.service = service == null ? "" : service;
      this.environmentId = environmentId == null ? "" : environmentId;
    }

    String subject() {
      return sdkAppSubject(service, environmentId);
    }
  }

  /** The only policy family an SDK pull accepts. */
  static final String FAMILY = "admission.input";

  private static PolicyCheck refused(String status, String code) {
    PolicyCheck c = new PolicyCheck();
    c.status = status;
    c.rejectCode = code;
    return c;
  }

  /**
   * Steps 1-7 of contract 2.2 over one GET /v1/sdk/policy 200 body, against what the SDK holds
   * from setup. With no pin, org or bound service held, the pull is refused (no_pin) before
   * anything is verified.
   */
  static PolicyCheck verifyPolicy(Map<String, Object> resp, Held held, Last last, List<String> advertised) {
    Map<String, Object> r = obj(resp.get("resource"));
    if (r == null) {
      PolicyCheck c = new PolicyCheck();
      c.status = "none";
      return c;
    }
    String pin = held.pin;
    String orgId = held.orgId;
    if (pin.isEmpty() || orgId.isEmpty() || goTrimSpace(held.service).isEmpty()) {
      return refused("no_pin", "no_pin");
    }
    String body = str(r.get("body"));
    if (!sha256Hex(body.getBytes(StandardCharsets.UTF_8)).equals(str(r.get("body_hash")))) {
      return refused("verify_failed", "body_hash");
    }
    byte[] pub = b64url(str(r.get("public_key")));
    if (!sha256Hex(pub).equals(pin.strip().toLowerCase(Locale.ROOT))) {
      return refused("key_changed", "key_changed");
    }
    Map<String, Object> binding = obj(r.get("binding"));
    boolean ok;
    try {
      ok = ed25519Verify(pub, signingMessage(r, binding), b64url(str(r.get("signature"))));
    } catch (IllegalArgumentException e) {
      ok = false;
    }
    if (!ok) {
      return refused("verify_failed", "signature");
    }
    // Step 4: the signed binding names the held org and app; the unsigned answer must name that
    // same app (it never chooses the subject).
    String subject = held.subject();
    if (binding == null
        || !str(binding.get("org_id")).equals(orgId)
        || !str(binding.get("subject")).equals(subject)
        || !str(binding.get("target")).isEmpty()
        || !sdkAppSubject(str(resp.get("service")), str(resp.get("environment_id"))).equals(subject)) {
      return refused("verify_failed", "binding");
    }
    if (!FAMILY.equals(r.get("family")) || !FAMILY.equals(resp.get("family"))) {
      return refused("verify_failed", "family");
    }
    long version = asLong(r.get("version"));
    String digest = sha256Hex(signingMessage(r, null));
    if (last != null && (version < last.version || (version == last.version && !digest.equals(last.digest)))) {
      return refused("verify_failed", "version_replay");
    }
    PolicyPlan p = planFor(body, advertised);
    if (p.outcome.equals("refuse_policy")) {
      PolicyCheck c = refused("capability_mismatch", p.rejectCode);
      c.missing = p.missing;
      return c;
    }
    PolicyCheck c = new PolicyCheck();
    c.status = "accepted";
    c.version = version;
    c.digest = digest;
    c.judged = p.outcome.equals("route_to_org");
    c.body = p.body;
    c.service = str(resp.get("service"));
    return c;
  }

  // --- the HTTP seam ---------------------------------------------------------------------------

  /** One HTTP exchange: status, lower-cased headers, body ("" on failure with status 0). */
  static final class Reply {
    final int status;
    final Map<String, String> headers;
    final String body;

    Reply(int status, Map<String, String> headers, String body) {
      this.status = status;
      this.headers = headers;
      this.body = body;
    }
  }

  /** The transport the policy and lease clients use (replaced in tests). */
  interface Fetch {
    Reply send(String method, String url, Map<String, String> headers, String body) throws Exception;
  }

  static final Fetch HTTP =
      (method, url, headers, body) -> {
        Map<String, String> h = new LinkedHashMap<>(headers);
        h.put("User-Agent", Http.USER_AGENT);
        Http.Raw raw =
            Http.send(
                new Http.Call(
                    method,
                    url,
                    h,
                    body == null ? null : body.getBytes(StandardCharsets.UTF_8),
                    java.time.Duration.ofSeconds(5),
                    Http.isLoopbackUrl(url)));
        return new Reply(raw.status, raw.headers, raw.body == null ? "" : new String(raw.body, StandardCharsets.UTF_8));
      };

  static void log(Level level, String line) {
    try {
      Util.LOG.log(level, line);
    } catch (RuntimeException e) {
      // logging never breaks admit()
    }
  }

  // --- policy client -----------------------------------------------------------------------------

  /**
   * Pulls GET /v1/sdk/policy with ETag and holds the last accepted body; a refused delivery keeps
   * it. The replay floor (the highest version accepted for the held subject) is read from
   * floorPath at start and raised there on every accept (finding L1c).
   */
  static final class PolicyClient {
    final String gateway;
    private final String key;
    final String pin;
    final String orgId;
    final Held held;
    final String floorPath;
    Last floor;
    private final Fetch fetch;
    String etag = "";
    PolicyCheck accepted;
    String status = "none";
    String rejectCode = "";
    List<String> missing = List.of();
    /** The newest published version already warned about. */
    private long staleWarned;

    PolicyClient(String gateway, String key, Held held, Fetch fetch, String floorPath) {
      this.gateway = gateway;
      this.key = key;
      this.held = held;
      this.pin = held.pin;
      this.orgId = held.orgId;
      this.fetch = fetch;
      this.floorPath = floorPath == null ? "" : floorPath;
      if (!held.pin.isEmpty() && !held.orgId.isEmpty() && !goTrimSpace(held.service).isEmpty()) {
        this.floor = PolicyFloor.read(this.floorPath, PolicyFloor.key(held.orgId, held.subject()));
      }
    }

    private void raiseFloor(long version, String digest) {
      if (floor != null && floor.version == version && floor.digest.equals(digest)) {
        return;
      }
      floor = new Last(version, digest);
      try {
        PolicyFloor.write(floorPath, PolicyFloor.key(held.orgId, held.subject()), floor);
      } catch (java.io.IOException | RuntimeException e) {
        log(
            Level.WARNING,
            "superbased: the accepted policy version could not be recorded in "
                + floorPath
                + " ("
                + e.getClass().getSimpleName()
                + "), so a restart does not remember it; check that folder is writable (see "
                + DOCS_POLICY
                + ")");
      }
    }

    synchronized long version() {
      return accepted == null ? 0 : accepted.version;
    }

    synchronized PolicyCheck accepted() {
      return accepted;
    }

    @SuppressWarnings("unchecked")
    synchronized String refresh() {
      Map<String, String> h = new LinkedHashMap<>();
      h.put("Authorization", "Bearer " + key);
      h.put("Accept", "application/json");
      if (!etag.isEmpty()) {
        h.put("If-None-Match", etag);
      }
      Reply res;
      try {
        res = fetch.send("GET", gateway + "/v1/sdk/policy?family=admission.input", h, null);
      } catch (Exception e) {
        log(
            Level.WARNING,
            "superbased: the AI app policy could not be fetched ("
                + e.getClass().getSimpleName()
                + "); requests go to the organization's check until it can (see "
                + DOCS_POLICY
                + ")");
        return status;
      }
      if (res.status == 304) {
        return status;
      }
      if (res.status != 200) {
        log(
            Level.WARNING,
            "superbased: the organization answered "
                + res.status
                + " to the policy pull; requests go to the organization's check (see "
                + DOCS_POLICY
                + ")");
        return status;
      }
      Object parsed;
      try {
        parsed = Json.parse(res.body);
      } catch (RuntimeException e) {
        return status;
      }
      if (!(parsed instanceof Map)) {
        return status;
      }
      PolicyCheck v = verifyPolicy((Map<String, Object>) parsed, held, floor, ADVERTISED);
      status = v.status;
      rejectCode = v.rejectCode;
      missing = v.missing;
      String tag = res.headers.getOrDefault("etag", "");
      switch (v.status) {
        case "accepted":
          accepted = v;
          etag = tag;
          raiseFloor(v.version, v.digest);
          break;
        case "none":
          accepted = null;
          etag = tag;
          break;
        case "no_pin":
          log(Level.WARNING, NO_PIN_WARNING);
          break;
        case "key_changed":
          log(Level.WARNING, KEY_CHANGED_WARNING);
          break;
        case "capability_mismatch":
          log(Level.WARNING, refusalMessage(v.rejectCode, v.missing));
          {
            // A signed delivery this SDK cannot run while an older one stays
            // in force: the organization published a newer version (2.7).
            Map<String, Object> delivered = obj(((Map<String, Object>) parsed).get("resource"));
            long pub = delivered == null ? 0 : asLong(delivered.get("version"));
            if (accepted != null && pub > accepted.version && pub > staleWarned) {
              staleWarned = pub;
              log(Level.WARNING, staleLine(accepted.version, pub));
            }
          }
          break;
        default:
          log(Level.WARNING, "superbased: the organization's AI app policy failed verification (" + v.rejectCode + "); the last accepted policy stays in force; re-run superbased-sdk setup if this persists (see " + DOCS_POLICY + ")");
      }
      return v.status;
    }

    /** The POST /v1/sdk/policy/state body (contract 2.4). */
    synchronized Map<String, Object> stateReport(String instanceId, String route, String routeSource) {
      Map<String, Object> out = new LinkedHashMap<>();
      out.put("family", "admission.input");
      out.put("instance_id", instanceId);
      out.put("route", route);
      out.put("route_source", routeSource);
      out.put("applied_version", accepted == null ? 0L : accepted.version);
      if (accepted != null) {
        out.put("applied_digest", accepted.digest);
      }
      out.put("status", status);
      if (!rejectCode.isEmpty() && !"accepted".equals(status) && !"none".equals(status)) {
        out.put("reject_code", rejectCode);
      }
      if (!missing.isEmpty()) {
        out.put("missing_capabilities", new ArrayList<>(missing));
      }
      out.put("capabilities", new ArrayList<>(ADVERTISED));
      out.put("sdk_lang", "java");
      out.put("sdk_version", Superbased.VERSION);
      return out;
    }
  }

  /** The report for a route other than in-sdk: status none, nothing applied. */
  static Map<String, Object> stateReportNoPolicy(String instanceId, String route, String routeSource) {
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("family", "admission.input");
    out.put("instance_id", instanceId);
    out.put("route", route);
    out.put("route_source", routeSource);
    out.put("applied_version", 0L);
    out.put("status", "none");
    out.put("capabilities", new ArrayList<>(ADVERTISED));
    out.put("sdk_lang", "java");
    out.put("sdk_version", Superbased.VERSION);
    return out;
  }

  // --- lease client (2.3) -------------------------------------------------------------------------

  /** One held slice. */
  static final class Lease {
    String leaseId = "";
    long sliceTokens;
    long spentTokens;
    String expiresAt = "";
    String enforcement = "";
  }

  /** Where a request goes after the lease check: local, org, deny (reason) or allow (degraded). */
  static final class LeaseDecision {
    final String where;
    final String reason;
    final String degraded;

    LeaseDecision(String where, String reason, String degraded) {
      this.where = where;
      this.reason = reason;
      this.degraded = degraded;
    }
  }

  /** Token-cap slices from POST /v1/sdk/lease. */
  static final class LeaseClient {
    private final Function<Map<String, Object>, Map<String, Object>> post;
    final String instanceId;
    private final LongSupplier clockMillis;
    final List<Lease> leases = new ArrayList<>();
    int strictCaps;
    final List<String> refused = new ArrayList<>();
    long skewMs = 2000;
    long renewMs = 10000;
    private long renewedAt;
    /**
     * The org answered an acquire. Until it has (the lease route absent on an
     * older org server, a 503 lease_unavailable, the network), every request
     * goes to the org check, so the app's caps are never decided without the
     * org (contract 2.3); an acquire is retried at most once per renew interval.
     */
    private boolean confirmed;
    private long triedAt = Long.MIN_VALUE;

    LeaseClient(Function<Map<String, Object>, Map<String, Object>> post, String instanceId, LongSupplier clockMillis) {
      this.post = post;
      this.instanceId = instanceId;
      this.clockMillis = clockMillis;
    }

    @SuppressWarnings("unchecked")
    synchronized void apply(Map<String, Object> a) {
      leases.clear();
      Object ls = a.get("leases");
      if (ls instanceof List) {
        for (Object x : (List<Object>) ls) {
          Map<String, Object> m = obj(x);
          if (m == null) {
            continue;
          }
          Lease l = new Lease();
          l.leaseId = str(m.get("lease_id"));
          l.sliceTokens = asLong(m.get("slice_tokens"));
          l.spentTokens = asLong(m.get("spent_tokens"));
          l.expiresAt = str(m.get("expires_at"));
          l.enforcement = str(m.get("enforcement"));
          leases.add(l);
        }
      }
      Object sc = a.get("strict_caps");
      strictCaps = sc instanceof List ? ((List<Object>) sc).size() : 0;
      refused.clear();
      Object rf = a.get("refused");
      if (rf instanceof List) {
        for (Object x : (List<Object>) rf) {
          Map<String, Object> m = obj(x);
          refused.add(m == null ? "" : str(m.get("code")));
        }
      }
      long sk = asLong(a.get("skew_ms"));
      long rn = asLong(a.get("renew_every_ms"));
      skewMs = sk > 0 ? sk : skewMs;
      renewMs = rn > 0 ? rn : renewMs;
      renewedAt = clockMillis.getAsLong();
      confirmed = true;
    }

    private synchronized List<Map<String, Object>> spent() {
      List<Map<String, Object>> out = new ArrayList<>();
      for (Lease l : leases) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("lease_id", l.leaseId);
        m.put("spent_tokens", l.spentTokens);
        out.add(m);
      }
      return out;
    }

    boolean acquire() {
      Map<String, Object> body = new LinkedHashMap<>();
      body.put("op", "acquire");
      body.put("instance_id", instanceId);
      synchronized (this) {
        triedAt = clockMillis.getAsLong();
      }
      Map<String, Object> a = post.apply(body);
      if (a == null) {
        synchronized (this) {
          confirmed = false;
        }
        return false;
      }
      apply(a);
      return true;
    }


    boolean renew() {
      Map<String, Object> body = new LinkedHashMap<>();
      body.put("op", "renew");
      body.put("instance_id", instanceId);
      body.put("leases", spent());
      Map<String, Object> a = post.apply(body);
      if (a == null) {
        return false;
      }
      apply(a);
      return true;
    }

    void release() {
      List<Map<String, Object>> s = spent();
      synchronized (this) {
        leases.clear();
      }
      if (!s.isEmpty()) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("op", "release");
        body.put("instance_id", instanceId);
        body.put("leases", s);
        post.apply(body);
      }
    }

    private static long parseTime(String s) {
      try {
        return OffsetDateTime.parse(s).toInstant().toEpochMilli();
      } catch (DateTimeParseException | NullPointerException e) {
        return Long.MIN_VALUE;
      }
    }

    LeaseDecision check() {
      long now = clockMillis.getAsLong();
      boolean ok;
      boolean retry;
      synchronized (this) {
        ok = confirmed;
        retry = triedAt == Long.MIN_VALUE || now - triedAt >= renewMs;
      }
      if (!ok && (!retry || !acquire())) {
        return new LeaseDecision("org", "", "");
      }
      boolean due;
      synchronized (this) {
        due = !leases.isEmpty() && now - renewedAt >= renewMs;
      }
      if (due) {
        renew();
      }
      List<Lease> expired = new ArrayList<>();
      boolean exhausted = false;
      synchronized (this) {
        if (strictCaps > 0 || refused.contains("holders_full")) {
          return new LeaseDecision("org", "", "");
        }
        if (refused.contains("cap_exhausted")) {
          return new LeaseDecision("deny", CAP_EXHAUSTED_REASON, "");
        }
        for (Lease l : leases) {
          long t = parseTime(l.expiresAt);
          if (t == Long.MIN_VALUE || now >= t - skewMs) {
            expired.add(l);
          }
          exhausted = exhausted || l.spentTokens >= l.sliceTokens;
        }
      }
      if (!expired.isEmpty() && !renew()) {
        for (Lease l : expired) {
          if (l.enforcement.isEmpty() || l.enforcement.equals("hard")) {
            return new LeaseDecision("deny", LEASE_EXPIRED_REASON, "");
          }
        }
        return new LeaseDecision("allow", "", "lease_unconfirmed");
      }
      if (exhausted) {
        release();
        if (!acquire()) {
          return new LeaseDecision("org", "", "");
        }
        boolean again;
        synchronized (this) {
          again = !leases.isEmpty() || strictCaps > 0 || !refused.isEmpty();
        }
        if (again) {
          return check();
        }
      }
      return new LeaseDecision("local", "", "");
    }

    /** Draw {@code tokens} from every held slice (after the model call's usage is known). */
    synchronized void record(long tokens) {
      long t = Math.max(0, tokens);
      for (Lease l : leases) {
        l.spentTokens += t;
      }
    }

    synchronized boolean holding() {
      return !leases.isEmpty();
    }
  }

  /** The AI Apps seam lines setup writes after dashboard_url, in this order, each only when set. */
  static List<String> seamCredentialLines(
      String admissionRoute, String policyKeyPin, String orgId, String service, String environmentId) {
    List<String> out = new ArrayList<>();
    String[][] rows = {
      {"policy_key_pin", policyKeyPin},
      {"org_id", orgId},
      {"service", service},
      {"environment_id", environmentId},
      {"admission_route", admissionRoute}
    };
    for (String[] r : rows) {
      if (r[1] != null && !r[1].isEmpty()) {
        out.add(r[0] + "=" + r[1]);
      }
    }
    return out;
  }

  /** The pin setup writes for a minted org policy key: hex(sha256(raw key)); "" for an unusable key. */
  static String pinFor(String orgPolicyPublicKey) {
    byte[] raw = b64url(orgPolicyPublicKey == null ? "" : orgPolicyPublicKey.strip());
    return raw.length == 32 ? sha256Hex(raw) : "";
  }
}
