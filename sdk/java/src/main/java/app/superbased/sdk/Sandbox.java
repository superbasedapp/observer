package app.superbased.sdk;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Sandboxes for your AI apps (component {@code apps.sandbox}, beta, off by
 * default on the node; the shared cases are
 * {@code sdk/contract/sandbox-cases.json}).
 *
 * <pre>{@code
 * Sandbox sb = Sandbox.local();
 * Sandbox.Box box = sb.create(new Sandbox.CreateOptions().profile("py-data"));
 * box.writeFiles(List.of(Sandbox.File.text("main.py", "print(6*7)")));
 * Sandbox.RunResult r = box.run(Sandbox.Command.argv("python3", "main.py"));
 * box.runStream(Sandbox.Command.code("print(1)", null), new Sandbox.RunOptions(), ev -> {});
 * Sandbox.FileContent f = box.readFile("out.txt");
 * box.extend(900);
 * box.stop();
 * Sandbox.RunResult one = sb.runCode("print(42)");
 * }</pre>
 *
 * <p>Backend-neutral: a box is an id, a profile a name kept on the node,
 * isolation {@code process}, {@code container}, {@code userspace_kernel} or
 * {@code hw_vm}, the network {@code none} (the default) or {@code internet}.
 * The node picks the sandbox backend.
 *
 * <p>Auth: an app token ({@code sbat1_...}, scope {@code sdk:sandbox}) a
 * person minted for this one app with
 * {@code observer apps sandbox token mint <name>} or on the dashboard; an app
 * never asks for one. Pass it or set {@code SUPERBASED_APP_TOKEN}. The node
 * must be this machine ({@code 127.0.0.1}, {@code ::1} or {@code localhost}),
 * so the token never leaves it; it is only ever sent in the
 * {@code Authorization} header and never appears in an error message or in
 * {@link #toString()}.
 */
public final class Sandbox {
  /** The sandbox API version this SDK speaks. */
  public static final int API_VERSION = 1;
  /** The environment variable the app token is read from. */
  public static final String APP_TOKEN_ENV = "SUPERBASED_APP_TOKEN";
  /** The environment variable the node address is read from. */
  public static final String NODE_ENV = "SUPERBASED_NODE_URL";
  /** The path prefix of the node's sandbox routes. */
  public static final String PREFIX = "/api/sdk/sandbox";
  /** The scope an app token needs. */
  public static final String SCOPE = "sdk:sandbox";
  /** The node address used when none is given. */
  public static final String DEFAULT_NODE = "http://127.0.0.1:8081";

  /** No token was given and {@code SUPERBASED_APP_TOKEN} is empty. */
  public static final String NO_APP_TOKEN = "no_app_token";
  /** The node address is not this machine. */
  public static final String NODE_NOT_LOOPBACK = "node_not_loopback";
  /** The node did not answer. */
  public static final String NODE_UNREACHABLE = "node_unreachable";
  /** The node has no sandbox routes. */
  public static final String SANDBOX_UNSUPPORTED = "sandbox_unsupported";
  /** The SDK's own timeout fired before the node finished the call. */
  public static final String TIMEOUT = "timeout";

  /** How long a create (and the create half of a one-shot run) may take: a cold image pull is slow. */
  public static final Duration CREATE_TIMEOUT = Duration.ofMinutes(6);
  /** What a run waits beyond its wall-clock limit. */
  public static final Duration RUN_MARGIN = Duration.ofSeconds(60);
  /** The wall-clock limit a run is waited for when it lowers none (the node's default). */
  public static final Duration DEFAULT_WALL = Duration.ofSeconds(600);

  private static final Set<String> LOOPBACK_HOSTS = Set.of("127.0.0.1", "::1", "localhost");

  /**
   * A refused or failed sandbox call. {@link #status()} is the HTTP status,
   * or 0 when the SDK refused the call itself, the node did not answer or a
   * stream's error event ended the run. The message never holds the token.
   */
  public static final class SandboxException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final String code;
    private final int status;

    /**
     * A sandbox error.
     *
     * @param code the node's error code or one of the SDK's own codes
     * @param status the HTTP status, 0 when there was none
     * @param message the human-readable reason
     */
    public SandboxException(String code, int status, String message) {
      super(message);
      this.code = code;
      this.status = status;
    }

    /**
     * The error code.
     *
     * @return the node's code ({@code sandbox_off}, {@code quota_exceeded}, ...) or the SDK's own
     */
    public String code() {
      return code;
    }

    /**
     * The HTTP status.
     *
     * @return the status, 0 when there was none
     */
    public int status() {
      return status;
    }
  }

  /** Where sandbox calls go; an unset field comes from the environment. */
  public static final class Options {
    String nodeUrl;
    String appToken;
    Duration timeout;

    /** Options with every field from the environment. */
    public Options() {}

    /**
     * This machine's Observer node ({@code SUPERBASED_NODE_URL}, else {@code http://127.0.0.1:8081}).
     *
     * @param v the node address: http or https on 127.0.0.1, ::1 or localhost
     * @return these options
     */
    public Options nodeUrl(String v) {
      nodeUrl = v;
      return this;
    }

    /**
     * The app token ({@code SUPERBASED_APP_TOKEN} when unset).
     *
     * @param v the token a person minted for this app
     * @return these options
     */
    public Options appToken(String v) {
      appToken = v;
      return this;
    }

    /**
     * The bound on calls that are not runs (default 2 minutes). A create waits at least
     * {@link Sandbox#CREATE_TIMEOUT}; a run waits its wall-clock limit plus {@link Sandbox#RUN_MARGIN}.
     *
     * @param v the timeout
     * @return these options
     */
    public Options timeout(Duration v) {
      timeout = v;
      return this;
    }

    /**
     * The options with the token hidden.
     *
     * @return a printable form
     */
    @Override
    public String toString() {
      return "Sandbox.Options{nodeUrl=" + nodeUrl + ", appToken=" + (appToken == null || appToken.isEmpty() ? "unset" : "set") + ", timeout=" + timeout + "}";
    }
  }

  /** What a box is asked for; an unset field is not sent. */
  public static final class CreateOptions {
    String profile;
    String minIsolation;
    String network;
    Integer ttlSeconds;
    String runId;

    /** No options: the node's defaults. */
    public CreateOptions() {}

    /**
     * A profile name kept on the node.
     *
     * @param v the profile
     * @return these options
     */
    public CreateOptions profile(String v) {
      profile = v;
      return this;
    }

    /**
     * The least isolation the box may have.
     *
     * @param v process, container, userspace_kernel or hw_vm
     * @return these options
     */
    public CreateOptions minIsolation(String v) {
      minIsolation = v;
      return this;
    }

    /**
     * The box's network.
     *
     * @param v none (the node's default) or internet
     * @return these options
     */
    public CreateOptions network(String v) {
      network = v;
      return this;
    }

    /**
     * How long the box lives.
     *
     * @param v seconds
     * @return these options
     */
    public CreateOptions ttlSeconds(int v) {
      ttlSeconds = v;
      return this;
    }

    /**
     * The run of the app the box belongs to.
     *
     * @param v the run id
     * @return these options
     */
    public CreateOptions runId(String v) {
      runId = v;
      return this;
    }

    void into(Map<String, Object> m) {
      if (profile != null) {
        m.put("profile", profile);
      }
      if (minIsolation != null) {
        m.put("min_isolation", minIsolation);
      }
      if (network != null) {
        m.put("network", network);
      }
      if (ttlSeconds != null) {
        m.put("ttl_seconds", ttlSeconds);
      }
      if (runId != null) {
        m.put("run_id", runId);
      }
    }
  }

  /** The limits an app may lower; an unset one is not sent. */
  public static final class Limits {
    Long wallMs;
    Long outputBytes;

    /** No limits lowered. */
    public Limits() {}

    /**
     * The run's wall-clock limit.
     *
     * @param v milliseconds
     * @return these limits
     */
    public Limits wallMs(long v) {
      wallMs = v;
      return this;
    }

    /**
     * The most output the run keeps.
     *
     * @param v bytes
     * @return these limits
     */
    public Limits outputBytes(long v) {
      outputBytes = v;
      return this;
    }

    Map<String, Object> wire() {
      Map<String, Object> m = new LinkedHashMap<>();
      if (wallMs != null) {
        m.put("wall_ms", wallMs);
      }
      if (outputBytes != null) {
        m.put("output_bytes", outputBytes);
      }
      return m.isEmpty() ? null : m;
    }
  }

  /** How a run goes. */
  public static final class RunOptions {
    Limits limits;
    Map<String, String> env;

    /** A run with the node's limits. */
    public RunOptions() {}

    /**
     * Environment variables for this run only, on top of the box's.
     *
     * @param v the names and values (null or empty: none sent)
     * @return these options
     */
    public RunOptions env(Map<String, String> v) {
      env = v == null ? null : new LinkedHashMap<>(v);
      return this;
    }

    /**
     * Lowers the run's limits.
     *
     * @param v the limits (null: none)
     * @return these options
     */
    public RunOptions limits(Limits v) {
      limits = v;
      return this;
    }
  }

  /** The one-shot run's options. */
  public static final class RunCodeOptions {
    final CreateOptions create = new CreateOptions();
    String runtime;
    List<File> files;
    Limits limits;
    Map<String, String> env;

    /** The node's defaults. */
    public RunCodeOptions() {}

    /**
     * Environment variables for the code's run.
     *
     * @param v the names and values (null or empty: none sent)
     * @return these options
     */
    public RunCodeOptions env(Map<String, String> v) {
      env = v == null ? null : new LinkedHashMap<>(v);
      return this;
    }

    /**
     * The one-shot box's options, to set in place.
     *
     * @return the box's create options
     */
    public CreateOptions box() {
      return create;
    }

    /**
     * The code's runtime.
     *
     * @param v python, node, bash or sh (null: python)
     * @return these options
     */
    public RunCodeOptions runtime(String v) {
      runtime = v;
      return this;
    }

    /**
     * Files written into the box before the code runs.
     *
     * @param v the files
     * @return these options
     */
    public RunCodeOptions files(List<File> v) {
      files = v == null ? null : List.copyOf(v);
      return this;
    }

    /**
     * Lowers the run's limits.
     *
     * @param v the limits (null: none)
     * @return these options
     */
    public RunCodeOptions limits(Limits v) {
      limits = v;
      return this;
    }
  }

  /** One file to write: text or bytes, at a path relative to the box's workspace. */
  public static final class File {
    final String path;
    final String text;
    final byte[] bytes;

    private File(String path, String text, byte[] bytes) {
      this.path = path;
      this.text = text;
      this.bytes = bytes;
    }

    /**
     * A text file (sent as {@code content}).
     *
     * @param path the path in the box's workspace
     * @param text the content
     * @return the file
     */
    public static File text(String path, String text) {
      return new File(path, text, null);
    }

    /**
     * A binary file (sent as {@code content_b64}).
     *
     * @param path the path in the box's workspace
     * @param bytes the content
     * @return the file
     */
    public static File bytes(String path, byte[] bytes) {
      return new File(path, null, bytes.clone());
    }

    /**
     * The file's path.
     *
     * @return the path in the box's workspace
     */
    public String path() {
      return path;
    }

    Map<String, Object> wire() {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("path", path);
      if (bytes != null) {
        m.put("content_b64", Base64.getEncoder().encodeToString(bytes));
      } else {
        m.put("content", text == null ? "" : text);
      }
      return m;
    }
  }

  /** Argv, or code in a runtime; build one with {@link #argv} or {@link #code}. */
  public static final class Command {
    final List<String> argv;
    final String code;
    final String runtime;

    private Command(List<String> argv, String code, String runtime) {
      this.argv = argv;
      this.code = code;
      this.runtime = runtime;
    }

    /**
     * A command to run.
     *
     * @param argv the program and its arguments
     * @return the command
     */
    public static Command argv(String... argv) {
      return new Command(List.of(argv), null, null);
    }

    /**
     * A command to run.
     *
     * @param argv the program and its arguments
     * @return the command
     */
    public static Command argv(List<String> argv) {
      return new Command(List.copyOf(argv), null, null);
    }

    /**
     * Code to run in a runtime.
     *
     * @param code the code
     * @param runtime python, node, bash or sh (null: python)
     * @return the command
     */
    public static Command code(String code, String runtime) {
      return new Command(null, code, runtime);
    }
  }

  /**
   * A box as the node describes it; a field the node did not send is "".
   *
   * @param id the box's id
   * @param profile the profile the box was made from
   * @param isolation the isolation the box got
   * @param network the box's network: none or internet
   * @param expiresAt when the box ends (RFC 3339)
   * @param maxExpiresAt the latest an extend can push expiresAt to (RFC 3339)
   * @param runId the run the box belongs to
   * @param backend the sandbox backend the node picked
   */
  public record BoxInfo(
      String id,
      String profile,
      String isolation,
      String network,
      String expiresAt,
      String maxExpiresAt,
      String runId,
      String backend) {
    static BoxInfo of(Map<String, Object> m) {
      return new BoxInfo(
          str(m, "id"),
          str(m, "profile"),
          str(m, "isolation"),
          str(m, "network"),
          str(m, "expires_at"),
          str(m, "max_expires_at"),
          str(m, "run_id"),
          str(m, "backend"));
    }
  }

  /**
   * An app's quota.
   *
   * @param boxesAtOnce how many boxes the app may hold open
   * @param runsPerMinute how many runs the app may start a minute
   * @param boxMinutesPerDay how many box minutes the app may use a day
   */
  public record Quota(long boxesAtOnce, long runsPerMinute, long boxMinutesPerDay) {}

  /**
   * How long the app's boxes may live.
   *
   * @param defaultSeconds a new box's life when none is asked for
   * @param maxSeconds the longest a box may live from its start
   */
  public record Lifetime(long defaultSeconds, long maxSeconds) {}

  /**
   * Where the app stands on the node.
   *
   * @param appId the app's id on the node
   * @param name the app's name
   * @param status the app token's status (active, revoked, ...)
   * @param backend the sandbox backend the node would use
   * @param profilesAllowed the profiles the app may ask for
   * @param quota the app's quota
   * @param lifetime how long the app's boxes may live
   * @param apiVersion the node's sandbox API version
   */
  public record AppStatus(
      String appId,
      String name,
      String status,
      String backend,
      List<String> profilesAllowed,
      Quota quota,
      Lifetime lifetime,
      int apiVersion) {
    @SuppressWarnings("unchecked")
    static AppStatus of(Map<String, Object> m) {
      List<String> profiles = new ArrayList<>();
      if (m.get("profiles_allowed") instanceof List) {
        for (Object o : (List<Object>) m.get("profiles_allowed")) {
          if (o instanceof String s) {
            profiles.add(s);
          }
        }
      }
      Map<String, Object> q = m.get("quota") instanceof Map ? (Map<String, Object>) m.get("quota") : Map.of();
      Map<String, Object> l = m.get("lifetime") instanceof Map ? (Map<String, Object>) m.get("lifetime") : Map.of();
      return new AppStatus(
          str(m, "app_id"),
          str(m, "name"),
          str(m, "status"),
          str(m, "backend"),
          List.copyOf(profiles),
          new Quota(num(q.get("boxes_at_once")), num(q.get("runs_per_minute")), num(q.get("box_minutes_per_day"))),
          new Lifetime(num(l.get("default_seconds")), num(l.get("max_seconds"))),
          (int) num(m.get("api_version")));
    }
  }

  /**
   * What a run ended with.
   *
   * @param exitCode the command's exit code, -1 when no exit status was read (the command never started)
   * @param outcome ok, error, timeout or another node outcome
   * @param stdout the run's standard output
   * @param stderr the run's standard error
   * @param stdoutTruncated the node cut stdout at its limit
   * @param stderrTruncated the node cut stderr at its limit
   * @param granted the limits the run got (wall_ms, output_bytes, ...)
   * @param used what the run used of them
   * @param execId the run's id on the node
   * @param detail the node's note on the outcome, "" when none
   */
  public record RunResult(
      int exitCode,
      String outcome,
      String stdout,
      String stderr,
      boolean stdoutTruncated,
      boolean stderrTruncated,
      Map<String, Long> granted,
      Map<String, Long> used,
      String execId,
      String detail) {
    static RunResult of(Map<String, Object> m, String outFallback, String errFallback) {
      String out = str(m, "stdout");
      String err = str(m, "stderr");
      return new RunResult(
          m.get("exit_code") instanceof Number ? ((Number) m.get("exit_code")).intValue() : -1,
          str(m, "outcome"),
          out.isEmpty() ? outFallback : out,
          err.isEmpty() ? errFallback : err,
          Boolean.TRUE.equals(m.get("stdout_truncated")),
          Boolean.TRUE.equals(m.get("stderr_truncated")),
          nums(m.get("granted")),
          nums(m.get("used")),
          str(m, "exec_id"),
          str(m, "detail"));
    }
  }

  /**
   * One event of a streamed run.
   *
   * @param type stdout, stderr or exit
   * @param data the output chunk ("" for exit)
   * @param result the run's result (exit only, else null)
   */
  public record RunEvent(String type, String data, RunResult result) {}

  /** What a file read gives back. */
  public static final class FileContent {
    private final String path;
    private final byte[] data;
    private final long size;

    FileContent(String path, byte[] data, long size) {
      this.path = path;
      this.data = data;
      this.size = size;
    }

    /**
     * The file's path as the node read it.
     *
     * @return the path
     */
    public String path() {
      return path;
    }

    /**
     * The file's bytes (the whole file: the node never cuts one).
     *
     * @return a copy of the bytes
     */
    public byte[] bytes() {
      return data.clone();
    }

    /**
     * The bytes read, as UTF-8 text.
     *
     * @return the text
     */
    public String text() {
      return new String(data, StandardCharsets.UTF_8);
    }

    /**
     * The file's size in bytes, as the node read it.
     *
     * @return bytes
     */
    public long size() {
      return size;
    }
  }

  // -- the client ----------------------------------------------------------

  private final String nodeUrl;
  private final String appToken;
  private final Duration timeout;
  private final HttpClient http;

  private Sandbox(Options o) {
    this.nodeUrl = o.nodeUrl;
    this.appToken = o.appToken;
    this.timeout = o.timeout == null ? Duration.ofMinutes(2) : o.timeout;
    this.http =
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(HttpClient.Builder.NO_PROXY)
            .connectTimeout(Duration.ofSeconds(10))
            .build();
  }

  /**
   * A client for this machine's node; the node and token come from the environment.
   *
   * @return the client
   */
  public static Sandbox local() {
    return new Sandbox(new Options());
  }

  /**
   * A client for a node with a token.
   *
   * @param nodeUrl the node address (null or "": from the environment)
   * @param appToken the app token (null or "": from the environment)
   * @return the client
   */
  public static Sandbox local(String nodeUrl, String appToken) {
    return new Sandbox(new Options().nodeUrl(nodeUrl).appToken(appToken));
  }

  /**
   * A client with options.
   *
   * @param o the options (null: every field from the environment)
   * @return the client
   */
  public static Sandbox local(Options o) {
    return new Sandbox(o == null ? new Options() : o);
  }

  /**
   * The client with the token hidden.
   *
   * @return a printable form
   */
  @Override
  public String toString() {
    return "Sandbox{nodeUrl=" + nodeUrl + ", appToken=" + (appToken == null || appToken.isEmpty() ? "unset" : "set") + "}";
  }

  /**
   * Whether a node address is one a sandbox call may go to: http or https
   * on 127.0.0.1, ::1 or localhost.
   *
   * @param nodeUrl the address
   * @return true when it is this machine
   */
  public static boolean nodeIsLoopback(String nodeUrl) {
    return node(nodeUrl) != null;
  }

  /** {base, addr} of a loopback node, or null. */
  private static String[] node(String raw) {
    if (raw == null) {
      return null;
    }
    URI u;
    try {
      u = new URI(raw.trim());
    } catch (URISyntaxException e) {
      return null;
    }
    String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
    if (!scheme.equals("http") && !scheme.equals("https")) {
      return null;
    }
    String host = u.getHost();
    if (host == null) {
      return null;
    }
    host = host.toLowerCase(Locale.ROOT);
    String bare = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    if (!LOOPBACK_HOSTS.contains(bare)) {
      return null;
    }
    String hostPart = bare.contains(":") ? "[" + bare + "]" : bare;
    String addr = scheme + "://" + hostPart + (u.getPort() >= 0 ? ":" + u.getPort() : "");
    String path = u.getRawPath() == null ? "" : u.getRawPath().replaceAll("/+$", "");
    return new String[] {addr + path, addr};
  }

  private static String env(String k) {
    String v = Env.get(k);
    return v == null ? "" : v.trim();
  }

  /** One call's resolved node and token. */
  private record Target(String base, String addr, String token) {
    String scrub(String s) {
      return token.isEmpty() || s == null ? s : s.replace(token, "[app token]");
    }

    @Override
    public String toString() {
      return "Target{" + addr + "}";
    }
  }

  private Target target() {
    String tok = appToken == null ? "" : appToken.trim();
    if (tok.isEmpty()) {
      tok = env(APP_TOKEN_ENV);
    }
    if (tok.isEmpty()) {
      throw new SandboxException(
          NO_APP_TOKEN,
          0,
          "No app token: a person mints one for this app with `observer apps sandbox token mint <name>` (or on the dashboard), and the app reads it from "
              + APP_TOKEN_ENV
              + ".");
    }
    String n = nodeUrl == null ? "" : nodeUrl.trim();
    if (n.isEmpty()) {
      n = env(NODE_ENV);
    }
    if (n.isEmpty()) {
      n = DEFAULT_NODE;
    }
    String[] bn = node(n);
    if (bn == null) {
      throw new SandboxException(
          NODE_NOT_LOOPBACK,
          0,
          "The sandbox node must be this machine (http or https on 127.0.0.1, ::1 or localhost), so the app token never leaves it; "
              + n.replace(tok, "[app token]")
              + " is not.");
    }
    return new Target(bn[0], bn[1], tok);
  }

  private HttpResponse<InputStream> send(Target t, String method, String path, Object body, Duration wait, boolean stream) {
    URI uri;
    try {
      uri = new URI(t.base() + path);
    } catch (URISyntaxException e) {
      throw new SandboxException("bad_request", 0, "The call's address could not be built.");
    }
    HttpRequest.Builder b =
        HttpRequest.newBuilder(uri).header("Accept", stream ? "application/x-ndjson, application/json" : "application/json");
    b.timeout(wait);
    b.header("Authorization", "Bearer " + t.token());
    if (body != null) {
      b.header("Content-Type", "application/json");
      b.method(method, HttpRequest.BodyPublishers.ofString(Json.write(body)));
    } else {
      b.method(method, HttpRequest.BodyPublishers.noBody());
    }
    HttpResponse<InputStream> resp;
    try {
      resp = http.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
    } catch (HttpTimeoutException e) {
      throw timeoutError(t, wait);
    } catch (IOException e) {
      throw new SandboxException(NODE_UNREACHABLE, 0, "The Observer node at " + t.addr() + " did not answer. Start Observer with `observer start`.");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new SandboxException("interrupted", 0, "The sandbox call was interrupted.");
    }
    int s = resp.statusCode();
    if (s < 200 || s >= 300) {
      String text;
      try (InputStream in = resp.body()) {
        text = new String(in.readNBytes(1 << 20), StandardCharsets.UTF_8);
      } catch (IOException e) {
        text = "";
      }
      throw answerError(t, s, text);
    }
    return resp;
  }

  private static SandboxException timeoutError(Target t, Duration wait) {
    return new SandboxException(
        TIMEOUT, 0, "The Observer node at " + t.addr() + " did not finish the call within the SDK's " + wait.toSeconds() + "s timeout.");
  }

  /** The SDK's timeout for a run: its wall-clock limit (the node's default when none) plus {@link #RUN_MARGIN}. */
  static Duration runTimeout(Limits l) {
    Duration wall = l == null || l.wallMs == null || l.wallMs <= 0 ? DEFAULT_WALL : Duration.ofMillis(l.wallMs);
    return wall.plus(RUN_MARGIN);
  }

  private Duration createTimeout() {
    return timeout.compareTo(CREATE_TIMEOUT) > 0 ? timeout : CREATE_TIMEOUT;
  }

  static Map<String, String> envWire(Map<String, String> env) {
    if (env == null || env.isEmpty()) {
      return null;
    }
    for (Map.Entry<String, String> e : env.entrySet()) {
      String k = e.getKey();
      String v = e.getValue();
      if (k == null || k.isEmpty() || k.indexOf('=') >= 0 || k.indexOf('\0') >= 0 || v == null || v.indexOf('\0') >= 0) {
        throw new SandboxException("bad_request", 0, "The environment name \"" + k + "\" is not one a command can take.");
      }
    }
    return env;
  }

  @SuppressWarnings("unchecked")
  private static SandboxException answerError(Target t, int status, String text) {
    try {
      Object o = Json.parse(text);
      if (o instanceof Map && ((Map<String, Object>) o).get("error") instanceof String) {
        Map<String, Object> m = (Map<String, Object>) o;
        return new SandboxException((String) m.get("error"), status, t.scrub(str(m, "message")));
      }
    } catch (IllegalArgumentException e) {
      // not the envelope
    }
    if (status == 404) {
      return new SandboxException(
          SANDBOX_UNSUPPORTED,
          status,
          "The node at " + t.addr() + " has no sandbox routes: an older Observer or a build without the apps.sandbox component.");
    }
    String m = text.trim();
    return new SandboxException("http_" + status, status, t.scrub(m.length() > 500 ? m.substring(0, 500) : m));
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> call(String method, String path, Object body, Duration wait) {
    Target t = target();
    HttpResponse<InputStream> resp = send(t, method, path, body, wait, false);
    try (InputStream in = resp.body()) {
      Object o = Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
      if (!(o instanceof Map)) {
        throw new SandboxException("bad_answer", resp.statusCode(), "The answer of the node at " + t.addr() + " is not the sandbox JSON.");
      }
      return (Map<String, Object>) o;
    } catch (HttpTimeoutException e) {
      throw timeoutError(t, wait);
    } catch (IOException e) {
      throw new SandboxException("transport", 0, "The answer of the node at " + t.addr() + " was cut off.");
    } catch (IllegalArgumentException e) {
      throw new SandboxException("bad_answer", resp.statusCode(), "The answer of the node at " + t.addr() + " is not the sandbox JSON.");
    }
  }

  /**
   * Where this app stands on the node: its status, quota and box lifetime.
   *
   * @return the app's status
   * @throws SandboxException when the call is refused or fails
   */
  public AppStatus status() {
    return AppStatus.of(call("GET", PREFIX + "/status", null, timeout));
  }

  /**
   * Creates a box with the node's defaults.
   *
   * @return the box
   * @throws SandboxException when the call is refused or fails
   */
  public Box create() {
    return create(null);
  }

  /**
   * Creates a box.
   *
   * @param o what the box is asked for (null: the node's defaults)
   * @return the box
   * @throws SandboxException when the call is refused or fails
   */
  public Box create(CreateOptions o) {
    Map<String, Object> body = new LinkedHashMap<>();
    if (o != null) {
      o.into(body);
    }
    return new Box(boxOf(call("POST", PREFIX + "/boxes", body, createTimeout())));
  }

  /**
   * A handle on a box created earlier; nothing is sent.
   *
   * @param id the box's id
   * @return the handle
   */
  public Box box(String id) {
    return new Box(BoxInfo.of(Map.of("id", id)));
  }

  /**
   * Runs one piece of code in a one-shot box (created, used and deleted by the node).
   *
   * @param code the code (python)
   * @return the run's result
   * @throws SandboxException when the call is refused or fails
   */
  public RunResult runCode(String code) {
    return runCode(code, null);
  }

  /**
   * Runs one piece of code in a one-shot box (created, used and deleted by the node).
   *
   * @param code the code
   * @param o the box, runtime, files and limits (null: the node's defaults)
   * @return the run's result
   * @throws SandboxException when the call is refused or fails
   */
  public RunResult runCode(String code, RunCodeOptions o) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("code", code);
    if (o != null) {
      if (o.runtime != null) {
        body.put("runtime", o.runtime);
      }
      o.create.into(body);
      if (o.files != null && !o.files.isEmpty()) {
        body.put("files", filesWire(o.files));
      }
      Map<String, String> e = envWire(o.env);
      if (e != null) {
        body.put("env", e);
      }
      Map<String, Object> l = o.limits == null ? null : o.limits.wire();
      if (l != null) {
        body.put("limits", l);
      }
    }
    Duration wait = CREATE_TIMEOUT.plus(runTimeout(o == null ? null : o.limits));
    return result(call("POST", PREFIX + "/run", body, wait));
  }

  private static List<Object> filesWire(List<File> files) {
    List<Object> out = new ArrayList<>();
    for (File f : files) {
      out.add(f.wire());
    }
    return out;
  }

  @SuppressWarnings("unchecked")
  private static RunResult result(Map<String, Object> m) {
    Object r = m.get("result");
    return RunResult.of(r instanceof Map ? (Map<String, Object>) r : Map.of(), "", "");
  }

  @SuppressWarnings("unchecked")
  private static BoxInfo boxOf(Map<String, Object> m) {
    Object b = m.get("box");
    return BoxInfo.of(b instanceof Map ? (Map<String, Object>) b : Map.of());
  }

  /**
   * A box: write files, run, read files, extend, stop. It is {@link AutoCloseable}: in a
   * try-with-resources block the box is deleted when the block ends.
   */
  public final class Box implements AutoCloseable {
    private volatile BoxInfo info;
    private final AtomicBoolean stopped = new AtomicBoolean();

    Box(BoxInfo info) {
      this.info = info;
    }

    /**
     * The box as the node last described it (updated by {@link #extend}).
     *
     * @return the box's info
     */
    public BoxInfo info() {
      return info;
    }

    /**
     * The box's id.
     *
     * @return the id
     */
    public String id() {
      return info.id();
    }

    /**
     * The box with no token in it.
     *
     * @return a printable form
     */
    @Override
    public String toString() {
      return "Sandbox.Box{" + info + "}";
    }

    private String path(String rest) {
      return PREFIX + "/boxes/" + URLEncoder.encode(info.id(), StandardCharsets.UTF_8).replace("+", "%20") + rest;
    }

    /**
     * Writes files into the box's workspace.
     *
     * @param files the files
     * @return how many were written
     * @throws SandboxException when the call is refused or fails
     */
    public int writeFiles(List<File> files) {
      Map<String, Object> body = new LinkedHashMap<>();
      body.put("files", filesWire(files));
      return (int) num(call("PUT", path("/files"), body, timeout).get("written"));
    }

    /**
     * Reads a file out of the box (the node's default maximum).
     *
     * @param path the path in the box's workspace
     * @return the content
     * @throws SandboxException when the call is refused or fails
     */
    public FileContent readFile(String path) {
      return readFile(path, 0);
    }

    /**
     * Reads a file out of the box.
     *
     * @param path the path in the box's workspace
     * @param max the most bytes to read (0: the node's default)
     * @return the content
     * @throws SandboxException when the call is refused or fails
     */
    public FileContent readFile(String path, int max) {
      String q = "?path=" + URLEncoder.encode(path, StandardCharsets.UTF_8);
      if (max > 0) {
        q += "&max=" + max;
      }
      Map<String, Object> m = call("GET", path("/files" + q), null, timeout);
      byte[] data;
      try {
        data = Base64.getDecoder().decode(str(m, "content_b64"));
      } catch (IllegalArgumentException e) {
        throw new SandboxException("bad_answer", 0, "The file's content is not base64.");
      }
      return new FileContent(str(m, "path"), data, num(m.get("size")));
    }

    /**
     * Extends the box's life by the node's default.
     *
     * @return the box as the node now describes it
     * @throws SandboxException when the call is refused or fails (lifetime_cap at the box's longest life)
     */
    public BoxInfo extend() {
      return extendWith(new LinkedHashMap<>());
    }

    /**
     * Extends the box's life to {@code ttlSeconds} from now (at most to {@link BoxInfo#maxExpiresAt()}).
     *
     * @param ttlSeconds the new life in seconds
     * @return the box as the node now describes it
     * @throws SandboxException when the call is refused or fails (lifetime_cap at the box's longest life)
     */
    public BoxInfo extend(int ttlSeconds) {
      Map<String, Object> body = new LinkedHashMap<>();
      body.put("ttl_seconds", ttlSeconds);
      return extendWith(body);
    }

    private BoxInfo extendWith(Map<String, Object> body) {
      BoxInfo b = boxOf(call("POST", path("/extend"), body, timeout));
      info = b;
      return b;
    }

    private Map<String, Object> execBody(Command cmd, RunOptions o, boolean stream) {
      Map<String, Object> m = new LinkedHashMap<>();
      if (cmd.argv != null) {
        m.put("argv", cmd.argv);
      } else {
        m.put("code", cmd.code);
        if (cmd.runtime != null) {
          m.put("runtime", cmd.runtime);
        }
      }
      Map<String, String> e = envWire(o == null ? null : o.env);
      if (e != null) {
        m.put("env", e);
      }
      if (stream) {
        m.put("stream", true);
      }
      Map<String, Object> l = o == null || o.limits == null ? null : o.limits.wire();
      if (l != null) {
        m.put("limits", l);
      }
      return m;
    }

    /**
     * Runs a command or code with the node's limits.
     *
     * @param cmd argv or code
     * @return the whole result
     * @throws SandboxException when the call is refused or fails
     */
    public RunResult run(Command cmd) {
      return run(cmd, null);
    }

    /**
     * Runs a command or code.
     *
     * @param cmd argv or code
     * @param o how the run goes (null: the node's limits)
     * @return the whole result
     * @throws SandboxException when the call is refused or fails
     */
    public RunResult run(Command cmd, RunOptions o) {
      Map<String, Object> body = execBody(cmd, o, false);
      return result(call("POST", path("/exec"), body, runTimeout(o == null ? null : o.limits)));
    }

    /**
     * Runs a command or code, giving each event to {@code fn} as it comes.
     *
     * @param cmd argv or code
     * @param o how the run goes (null: the node's limits)
     * @param fn called with each stdout, stderr and exit event (may be null)
     * @return the result, its stdout and stderr filled from the events
     * @throws SandboxException when the call is refused or fails, or on the stream's error event (status 0)
     */
    @SuppressWarnings("unchecked")
    public RunResult runStream(Command cmd, RunOptions o, Consumer<RunEvent> fn) {
      Target t = target();
      Map<String, Object> body = execBody(cmd, o, true);
      Duration wait = runTimeout(o == null ? null : o.limits);
      long deadline = System.nanoTime() + wait.toNanos();
      HttpResponse<InputStream> resp = send(t, "POST", path("/exec"), body, wait, true);
      StringBuilder out = new StringBuilder();
      StringBuilder err = new StringBuilder();
      InputStream raw = resp.body();
      AtomicBoolean timedOut = new AtomicBoolean();
      AtomicBoolean done = new AtomicBoolean();
      long left = Math.max(0, deadline - System.nanoTime());
      CompletableFuture.delayedExecutor(left, TimeUnit.NANOSECONDS)
          .execute(
              () -> {
                if (!done.get()) {
                  timedOut.set(true);
                  try {
                    raw.close();
                  } catch (IOException e) {
                    // the reader sees the close
                  }
                }
              });
      try (BufferedReader rd = new BufferedReader(new InputStreamReader(raw, StandardCharsets.UTF_8))) {
        String line;
        while ((line = rd.readLine()) != null) {
          line = line.trim();
          if (line.isEmpty()) {
            continue;
          }
          Map<String, Object> ev;
          try {
            ev = (Map<String, Object>) Json.parse(line);
          } catch (IllegalArgumentException | ClassCastException e) {
            throw new SandboxException("bad_answer", 0, "A line of the run's stream is not JSON.");
          }
          String type = str(ev, "type");
          switch (type) {
            case "stdout", "stderr" -> {
              String data = str(ev, "data");
              (type.equals("stdout") ? out : err).append(data);
              if (fn != null) {
                fn.accept(new RunEvent(type, data, null));
              }
            }
            case "exit" -> {
              Object r = ev.get("result");
              RunResult res = RunResult.of(r instanceof Map ? (Map<String, Object>) r : Map.of(), out.toString(), err.toString());
              if (fn != null) {
                fn.accept(new RunEvent("exit", "", res));
              }
              return res;
            }
            case "error" -> {
              String code = str(ev, "error");
              throw new SandboxException(code.isEmpty() ? "error" : code, 0, t.scrub(str(ev, "message")));
            }
            default -> {
              // an event this SDK does not know: skipped
            }
          }
        }
      } catch (IOException e) {
        if (timedOut.get()) {
          throw timeoutError(t, wait);
        }
        throw new SandboxException(NODE_UNREACHABLE, 0, "The run's stream from the node at " + t.addr() + " broke.");
      } finally {
        done.set(true);
      }
      if (timedOut.get()) {
        throw timeoutError(t, wait);
      }
      throw new SandboxException("stream_ended", 0, "The run's stream ended before its exit.");
    }

    /**
     * Deletes the box. Once it has been stopped (or closed), a second stop sends nothing and returns false.
     *
     * @return whether the node deleted it
     * @throws SandboxException when the call is refused or fails
     */
    public boolean stop() {
      if (!stopped.compareAndSet(false, true)) {
        return false;
      }
      try {
        return Boolean.TRUE.equals(call("DELETE", path(""), null, timeout).get("deleted"));
      } catch (SandboxException e) {
        stopped.set(false);
        throw e;
      }
    }

    /**
     * Deletes the box, once: a second close (or a close after {@link #stop}) sends nothing.
     *
     * @throws SandboxException when the delete is refused or fails
     */
    @Override
    public void close() {
      stop();
    }
  }

  // -- helpers -------------------------------------------------------------

  static String str(Map<String, Object> m, String k) {
    Object v = m.get(k);
    return v instanceof String ? (String) v : "";
  }

  static long num(Object v) {
    return v instanceof Number ? ((Number) v).longValue() : 0;
  }

  static Map<String, Long> nums(Object v) {
    Map<String, Long> out = new LinkedHashMap<>();
    if (v instanceof Map) {
      for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
        if (e.getValue() instanceof Number) {
          out.put(String.valueOf(e.getKey()), ((Number) e.getValue()).longValue());
        }
      }
    }
    return Collections.unmodifiableMap(out);
  }
}
