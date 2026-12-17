# superbased SDK for Java

Send your LLM app's and agents' traces to superbased over OpenTelemetry: to
the Observer on your machine while you build, to your organization's (or
superbased's hosted) gateway in production, or to both. Screen requests with
`admit()`, record scores and feedback, fetch managed prompts, run dataset
experiments with a CI gate, and read a trace's cost.

- Maven `app.superbased:superbased-sdk`, Java 17 or later, Apache-2.0.
- A thin layer over the official OpenTelemetry Java SDK (1.56) and its
  OTLP/HTTP exporter, sent with the JDK `HttpClient`. The one other runtime
  dependency is Gson (to read JSON).
- The same behaviour as the Python and TypeScript SDKs: its tests run every
  section of `sdk/contract/sdk-behaviour-cases.json`.

Full reference: [superbased.app/docs/sdk/java](https://superbased.app/docs/sdk/java)
(source `docs/sdk/java.md`: every option, its environment variable and
default, and the Python-to-Java name table).

## Install

Not on Maven Central yet. Install from a checkout into your local Maven
repository:

```bash
mvn -q -f /path/to/sdk/java install -DskipTests
```

```xml
<dependency>
  <groupId>app.superbased</groupId>
  <artifactId>superbased-sdk</artifactId>
  <version>0.6.0</version>
</dependency>
```

To use this machine's Observer, turn on Settings > Your apps in its
dashboard (or `[observability] enabled = true`). The SDK sends spans to
`http://127.0.0.1:4318/v1/traces` unless you point it elsewhere.

### A key without installing Observer

Java has no `setup` command of its own. Run the Node or Python one once in
the project with `--key-only`:

```bash
npx @superbased/sdk setup --key-only
```

(or `uvx superbased-sdk setup --key-only`). You approve once in the browser;
setup writes your own SDK key to a file only your user account can read, and
the Java SDK reads it from there: no environment variable to set and nothing
in the project folder. The key is never printed.

| OS | The SDK-held key file |
|---|---|
| Linux, macOS | `$XDG_CONFIG_HOME/superbased/sdk-credential`, else `~/.config/superbased/sdk-credential` |
| Windows | `%LOCALAPPDATA%\superbased\sdk-credential` |
| Any | `SUPERBASED_CREDENTIAL_FILE` names another path |

The SDK refuses the file (with a warning, then the next setting applies) when
it is a symlink, is not a regular file, is readable by other users or is
owned by another user; on Windows when it is a reparse point, is not inside
your own `%LOCALAPPDATA%` or is owned by another user. Its key goes only to
the gateway address stored beside it. When Observer on this machine is
signed in, its own key wins and the file is reported as unused. From 14 days
before the key expires the SDK says so; an expired key is not used (run
setup again). `Superbased.diagnostics()` shows `credential_source` and
`sdk_file` (`path`, `state`: `absent`, `used`, `unused`, `refused`,
`expired` or `not_read`, and the refused rule in `reason`; never the key).

The service name defaults to the `Implementation-Title` in your jar's
manifest (normalised), else `custom-app`; `service_name_source` in
diagnostics says which (`argument`, `env`, `manifest` or `default`).

On a terminal (not under `CI`), the first trace a process exports writes one
line to stderr with its link on the dashboard: `superbased: first trace from
this process: https://.../trajectories?trace=...&service=...&model_calls=any`
(the AI apps Explorer on that trace, every trace shown; the local dashboard's
`/apps/traces?trace=...` when it went to this machine).
`SUPERBASED_FIRST_TRACE_LINK=0` (or `false`, `off`) turns it off.

## Quick start

```java
import app.superbased.sdk.*;

public class Bot {
  public static void main(String[] args) {
    Superbased.init(InitOptions.builder().serviceName("support-bot").release("1.4.0").build());

    try (AttributeScope who = Superbased.propagateAttributes(
            TraceAttributes.builder().user("alice").sessionId("s-42").tenant("acme").build());
         SbSpan turn = Superbased.agentSpan("support-agent").start()) {
      Verdict v = Superbased.admit("What is your return window?",
          AdmitOptions.builder().model("gpt-5-nano").build());
      if (!v.allowed()) {
        return;
      }
      try (SbSpan s = Superbased.llmSpan("chat").model("gpt-5-nano").provider("openai")
              .prompt("What is your return window?").start()) {
        // ... call the model ...
        s.setUsage(Usage.builder()
            .inputTokens(1200)       // GROSS: cache reads and writes included
            .outputTokens(80)        // reasoning included
            .cacheReadTokens(1024)
            .responseId("chatcmpl-123")
            .response("30 days.")
            .build());
      }
      Superbased.score("helpful", true);
    } finally {
      Superbased.shutdown(); // flush before a short-lived process exits
    }
  }
}
```

## A tour

**Spans.** `span(name)` (any kind: `.kind(Kind.AGENT)`), `llmSpan`,
`toolSpan`, `retrieverSpan`, `agentSpan`, `embeddingSpan`. Each returns a
`SpanStarter`: set its options, then `.start()` in a try-with-resources
block, or `.call(s -> ...)` / `.run(s -> ...)`, which also record an
exception (ERROR) and set OK on success. The setters (`setUsage`,
`setContent`, `setInput`, `setOutput`, `setToolResult`, `setDocuments`,
`setRequestParams`) exist on `SbSpan` and as static methods taking any
OpenTelemetry `Span`, so they work on an instrumentation's spans too.

**Identity.** `propagateAttributes(TraceAttributes)` (a block) and
`identify(TraceAttributes)` (until `reset()`): end user, session, tenant,
tags, metadata, release, environment, on every span started inside.
`asBaggage(true)` also carries them in W3C baggage; `inject()`,
`extract(headers)` and `continueTrace(headers)` move a trace between
services.

**Where data goes.** `destination` `local`, `online` or `both`
(`SUPERBASED_DESTINATION`; with none set, this machine's choice, else
`local`). `online` needs `orgUrl` and an SDK key (`apiKey`,
`SUPERBASED_API_KEY`, or the credential file `observer sdk sign-in` writes,
which the SDK finds by asking this machine). `diagnostics()` says what was
chosen and why, and what is missing.

**admit().** `Superbased.admit(text, options)` asks the admission policy
before the agent runs and returns a `Verdict`. Name the model the call runs
on (`AdmitOptions.builder().model("gpt-5-nano")`): a policy that allows only
some models (`allow.models`) refuses a check that names none. It never
throws: no decision admits (or denies with `failClosed(true)`), is counted
(`admission_degraded`) and is warned about once a minute per cause, naming
the fix.

**Scores and feedback.** `score(name, value)` and `feedback(value)`: a
number, a boolean or a short label, on the current trace (pass
`spanId(...)` to score a span). Never throws; `ScoreResult.ok()` is true only
when every destination accepted it.

**Prompts.** `getPrompt(name)` fetches a managed prompt (label `production`,
or `.label("staging")`, or `.version(n)`), caches it, revalidates in the
background, and with `.fallback(...)` survives a registry that is down.
`prompt.compileText(values)` / `compileMessages(values)` fill
`{{placeholders}}`; `llmSpan(...).prompt(prompt)` stamps the span with the
prompt's name and version.

**Experiments.** `runExperiment(dataset, ExperimentOptions)` runs a task over
a dataset (a name, a `Dataset`, or a list of items), each item in its own
trace, scores each output with your `Evaluator`s, posts the results and reads
back the pass rate. `failUnder(0.9)` throws `ExperimentGateFailedException`
below it (uncaught on `main`, the JVM exits 1: a CI gate).

**Cost.** `getTraceCost(traceId)` returns the trace's cost with where each
number came from (`gateway_exact`, `proxy_exact`, `computed`, `reported`).
`gatewayHeaders()` and `stampGatewayRequestId(headers, span)` join a call
routed through the organization's AI gateway to its exact cost.

**The AI gateway.** The AI gateway is the proxy your app's model calls go
through: it prices each call exactly, holds your app's budgets and applies
your organization's model and admission rules. `Gateway.endpoint(provider,
upstream)` finds its address, first set wins: an address you pass
(`Gateway.endpoint(provider, upstream, url)`), then `SUPERBASED_AI_GATEWAY_URL`
(the gateway's address, without `/v1`), then your organization's address
`<org url>/ai/<upstream>` when the destination is `online`, then this
machine's app lane (`observer apps lane add`) when it is `local` or `both`. It
throws `Gateway.NotConfiguredException` when nothing applies, never falling
back to the provider itself. The provider is the client family
(`Gateway.PROVIDER_OPENAI`, whose base URL ends in `/v1`,
`PROVIDER_ANTHROPIC` or `PROVIDER_AZURE_OPENAI`); the upstream defaults to
`openai` or `anthropic`.

```java
GatewayEndpoint ep = Gateway.endpoint(Gateway.PROVIDER_OPENAI, null);
HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(ep.url("chat/completions")));
ep.headers().forEach(req::header); // identity, request id, traceparent, X-SBO-Upstream
String key = ep.apiKey();          // SUPERBASED_AI_GATEWAY_KEY; null on the machine lane
```

`Gateway.baseUrl(provider)` gives just the base URL for a client library.
On the machine's app lane `apiKey()` is null: send the provider's own key,
which the lane forwards; a remote gateway never needs it. A refusal reads with
`GatewayRefusalException.parse(status, body, headers)`: `kind()` is
`budget_exceeded` (402, with `budget()`), `model_not_allowed`,
`admission_denied`, `plan_required` (403), `quota_exceeded` (429, with
`retryAfter()`) or `other`, and `planRefusal()` (also its cause) carries the
plan detail when the plan is why.

**Content and sampling.** `captureContent` (default on),
`maxContentChars` (8000), a `mask((value, key) -> ...)` hook and a
`shouldExport(span -> ...)` hook apply to the exported copy of every span;
`sampleRate` (or `SUPERBASED_SAMPLE_RATE`, `OTEL_TRACES_SAMPLER[_ARG]`)
samples by trace id with the same rule as the other SDKs. With
`captureContent(false)` span errors go without their text too: an exception
keeps its class name, the stack trace keeps that name and the frames, an
ERROR status's description becomes the type (even one your code set), and
attributes holding error text, such as `error.message`, are dropped
([details](https://superbased.app/docs/sdk/java)). `mask` never sees
exception text.

## Where `admit()` checks: the admission route

The admission route is its own setting, separate from where traces go:
`InitOptions.builder().admissionRoute(...)`, else `SUPERBASED_ADMISSION_ROUTE`, else the SDK-held file's
`admission_route=` line. Unset, a destination you named maps to it (`online`
is `org`, `local` is `edge`, `both` is `both`); otherwise the route is `none`.

| Route | `admit()` checks |
|---|---|
| `in-sdk` | in your process, against your organization's signed admission policy (pulled from the gateway, verified against the key `setup` pinned); token caps are held as short leases. A judged policy, one this SDK cannot run, a cap that needs the organization, or no pinned key: the organization's check |
| `org` | your organization's gateway (`/v1/sdk/admit`) |
| `edge` | this machine's Observer (`SUPERBASED_NODE_URL`, default `http://127.0.0.1:8081`) |
| `both` | the organization first; when it has no policy (mode off), this machine |
| `none` | nothing, and no network call: the verdict is allowed (denied with fail-closed), `degraded` is `route_not_configured` and the reason says to run `superbased-sdk setup` or set `SUPERBASED_ADMISSION_ROUTE` |

An SDK never asks `127.0.0.1:8081` unless the route is `edge` or `both`. A
value that is not a route, or an `in-sdk` / `org` route with no gateway and
key, and `init()` throws with the next step. The route is logged once
(`superbased: admission route in-sdk (sdk_file)`, then ` - policy v12` once a
policy applies) and stamped on every verdict span (`sbo.admission.route`,
`sbo.admission.route_source`, `sbo.admission.policy_version`).

A machine whose Observer serves no admission check (started with
`--no-dashboard`, or not running) is found out when `init()` asks the machine:
it logs once `superbased: admission route edge asks this machine, but ...`
with the fix, and while nothing answers there the `edge` route, and the
machine half of `both`, makes no call. The verdict is allowed (denied with fail-closed),
`degraded` is `admission-unavailable`, with no HTTP status, and the reason
says why. Start Observer with its dashboard (`observer start`): `admit()`
asks the machine again in the background, at most every 30 seconds and never
on the call's path, and uses its check once it answers, so the app needs no
restart. Or use the `org` route with an SDK key.

`setup` binds the key it mints to your app, and writes `admission_route=in-sdk`,
the organization's key pin (`policy_key_pin=`), its id (`org_id=`) and the app
the key is bound to (`service=`, and `environment_id=` outside the default
environment) into the SDK-held file when your organization hands its policy
key over; set `policyKeyPin(...)`, `SUPERBASED_ORG_ID` and `SUPERBASED_BOUND_SERVICE`
(with `SUPERBASED_BOUND_ENVIRONMENT_ID` when the key is bound to an
environment) yourself for a key given by argument or environment. Without
all three the policy is not pulled and every check goes to the organization,
with a warning that names `superbased-sdk setup`. The policy's
`applies_to.services` is matched against the bound app, not the app's own
service name, and the highest policy version accepted is kept next to the
SDK-held file (`sdk-credential.policy-floor`), so a restart never goes back to
an older version. Pass `AdmitOptions.builder().model(...)`, `models`, `provider` and `tags` so the
policy's model and provider allow-lists and selectors can read them. Under
`in-sdk` the SDK also reports its route and policy state to the organization
(on a change, at most hourly) and draws each finished model call's tokens
from its lease. See the
[destination contract](https://superbased.app/docs/sdk#admission-route).

## When the plan does not include AI Apps

The organization's AI Apps gateway refuses ingest when its plan does not
include AI Apps (HTTP 403 `plan_required`) or this month's allowance is used
up (HTTP 429). The SDK reads that answer as a `PlanRefusalException`: a
`PlanRefusalException.PlanRequired` for the first, a
`PlanRefusalException.AllowanceExceeded` for the second. `getMessage()` says
why, and `upgradeUrl()` is where the organization's billing owner changes the
plan. It also has `kind()`, `code()`, `status()`, `capability()`, `plan()`
(the plan in force), `allowance()`, `plans()` (the plans that include more),
and on a 429 `quota()` and `retryAfter()`.

- `getPrompt`, `getDataset` and `runExperiment` throw the exception they always
  throw (`PromptException.FetchFailed`, `ExperimentException`), now with the
  refusal as its cause and its `planRefusal()`, so an existing `catch` still
  works.
- The calls that never throw carry it: `ScoreResult.planRefusal()`,
  `Verdict.planRefusal()` (from `admit()`) and `ExperimentResult.planRefusal()`.
  `getTraceCost` returns null, as for any failed read.
- Export never throws. A refused export shows in
  `Superbased.diagnostics().get("plan_refusal")` (a map of the same fields;
  `plan_refusal_at` says when), and the SDK logs one warning line a minute with
  the message and the upgrade URL. The last refusal of any call is kept there.
  On export, `retryAfter()` is not known (the OTLP exporter keeps the body but
  not the headers).

```java
try {
  Prompt p = Superbased.getPrompt("support-reply");
} catch (PromptException.FetchFailed e) {
  if (e.planRefusal() != null) {
    System.err.println(e.planRefusal().getMessage() + " " + e.planRefusal().upgradeUrl());
  }
}
```

`PlanRefusalException.parse(status, body, headers)` reads a refusal from any
HTTP answer, and returns null for anything else.

## Sandboxes (beta)

Run code your app or its model wrote in a sandbox, not on your machine. This
is beta and off by default on the node: a person turns on the
`apps.sandbox` component and a sandbox backend. The node picks the backend;
the API names none.

A person mints the app's token with
`observer apps sandbox token mint <name>` (or on the dashboard). It is shown
once. The app reads it from `SUPERBASED_APP_TOKEN` (or
`Sandbox.Options.appToken`); an app never asks for a token itself. The node is
`SUPERBASED_NODE_URL`, else `http://127.0.0.1:8081`, and it must be this
machine (`127.0.0.1`, `::1` or `localhost`): any other address throws
`node_not_loopback` before a call is made, so the token never leaves the
machine.

```java
Sandbox sb = Sandbox.local();
try (Sandbox.Box box = sb.create(new Sandbox.CreateOptions().profile("py-data").ttlSeconds(600))) {
  box.writeFiles(List.of(Sandbox.File.text("main.py", "open('out.txt','w').write(str(6*7))")));
  Sandbox.RunResult r =
      box.run(Sandbox.Command.argv("python3", "main.py"), new Sandbox.RunOptions().env(Map.of("GREETING", "hi")));
  Sandbox.FileContent f = box.readFile("out.txt"); // f.text(), f.size(): the whole file
  box.extend(900);
} // close() deletes the box, once

Sandbox.RunResult one = sb.runCode("print(42)", new Sandbox.RunCodeOptions().runtime("python"));
System.out.print(one.stdout());
```

`runStream` gives each stdout and stderr chunk to a callback as it comes and
returns the whole result. `readFile` answers the whole file: the node never
cuts one, and a file over the asked maximum (default and ceiling 4 MiB) is
refused with `too_large` (HTTP 413). A result's `exitCode()` is -1 when no
exit status was read (the command never started). A create waits up to 6
minutes (a cold image pull is slow) and a run its wall-clock limit (600 s when
none is given) plus 60 s.

A refused or failed call throws `Sandbox.SandboxException` with `code()`,
`status()` and `getMessage()`: the node's own code (`sandbox_off`,
`quota_exceeded`, `lifetime_cap`, `not_found` for a box that is gone,
`too_large`, ...), or `no_app_token`, `node_not_loopback`, `node_unreachable`
(start Observer with `observer start`), `timeout` (the SDK's own wait ran
out), `bad_request` (an environment name a command cannot take) and
`sandbox_unsupported` (an older Observer). The token is
only sent in the `Authorization` header and never appears in an exception or
in `toString()`.

## Logs, exceptions and runtime metrics

The SDK can also send your app's log records, its uncaught exceptions and a
small set of JVM metrics. All three are off until you turn them on. They go
only to your organization's gateway, never to the Observer on your machine.

```java
Superbased.init(InitOptions.builder()
    .logs("trace")        // off (default), errors, trace or all
    .metrics("runtime")   // needs superbased-sdk-apm
    .build());
```

Or without code: `SUPERBASED_LOGS=trace` and `SUPERBASED_METRICS=runtime`.

- Logs from `java.util.logging` need nothing extra. The SDK adds one handler
  to the root logger. Your own handlers keep working, and the SDK never
  changes a logger's level.
- Logback and Log4j2 need the add-on `app.superbased:superbased-sdk-apm`
  (see `../java-apm/README.md`). With it on the classpath, the SDK adds an
  appender named `superbased` to the root logger of the one you use. You
  write no appender configuration.
- Uncaught exceptions are recorded in every mode except `off`. The SDK
  installs a default uncaught exception handler and calls the one that was
  there before. The JVM still prints and exits as it would without the SDK.
- Runtime metrics (CPU, memory, GC, threads) also need the add-on. Without
  it, `diagnostics()` says `addon_missing` and the SDK writes one note.

The other settings: `logLevel`, `logRate` (records per minute, default 100,
bursts to twice that, a fifth of the burst kept for ERROR and above),
`logBodyMaxChars` (default 4096), `logAttributes` (send MDC fields, default
off) and `metricsInterval` (default 60 s). `captureContent(false)` and `mask`
apply to log messages and exception messages too. `captureContent(false)`
drops the message, the exception message and every MDC field (even with
`logAttributes`), and sends the stack trace without messages: each exception
line, causes and suppressed exceptions included, keeps only its class name,
and the frames stay, so errors group the same way. The SDK never sends its
own log lines or OpenTelemetry's, so a failed export cannot loop.

If you route `java.util.logging` into Logback or Log4j2 (a JUL-to-SLF4J
bridge, say), a record can arrive twice: once from each side. Keep one.

Full reference, shared by every SDK:
[superbased.app/docs/sdk/logs-and-metrics](https://superbased.app/docs/sdk/logs-and-metrics)
(source `docs/sdk/logs-and-metrics.md`).

## Build and test

```bash
mvn -B test
```

`CollectorCasesTest` runs the Java sections of
`../contract/collector-cases.json` and fails when one has no runner.
`InstallWeightTest` checks the runtime jars against the core's allow-list
and size cap in the same file. To build the add-on too, install the core
first (`mvn -B install -DskipTests`), then run `mvn -B test` in
`../java-apm`. CI builds both in one Maven reactor (`scripts/ci/sdk.sh java`).


`BehaviourCasesTest` runs every section of
`../contract/sdk-behaviour-cases.json` (one parameterized test per section,
named after it) and fails when a section has no Java runner.
`ContractFilesTest` runs the shared prompt compile and rollout cases and the
attribute-key list; `ApiTest` covers the rest. The contract directory is
`../contract` by default; elsewhere pass
`-Dsuperbased.contract.dir=<repo>/sdk/contract`.

## Changelog

### 0.6.0

- Span errors with content off. With `captureContent(false)`, exported spans
  no longer carry error text, an instrumentation's spans included. An
  `exception` event keeps `exception.type` and `exception.escaped` and loses
  `exception.message`; the stack trace keeps the class name and the frames.
  An ERROR status's description becomes the exception's type (else
  `error.type`, else empty), and that includes a description your own code
  set. Attributes holding error text, such as `error.message`, are dropped.
  An experiment item's error is posted as the exception's simple class
  name; `result.items()` keeps the message. If you read status descriptions
  from exported spans with content off, expect the type where the message
  was. With content on nothing changes.
- Logs, uncaught exceptions and runtime metrics (above), off by default.
  `java.util.logging` is built in. Logback, Log4j2 and runtime metrics come
  from the new add-on `app.superbased:superbased-sdk-apm` (`../java-apm`).
  The core's runtime jars do not change.

### 0.2.0 (not yet published)

- The SDK reads the SDK-held key file `setup --key-only` writes (paths and
  rules above): its destination is used after `SUPERBASED_DESTINATION` and
  before the machine's default (`destination_source` `sdk_file`), and its key
  after the machine's own (`credential_source` `sdk_file`). Windows reads this
  file under its own rule; the machine's sign-in file is still not read on
  Windows.
- The service name defaults to the main jar's `Implementation-Title` instead
  of `custom-app`. An app that relied on `custom-app` appears as a new
  service: set `serviceName` (or `SUPERBASED_SERVICE_NAME`) to keep the old
  one.
- One first-trace line on stderr with the dashboard link, on a terminal
  only.
- Also in 0.2.0: the AI gateway helpers and the plan refusals (above).
- Sandboxes (beta): `Sandbox` and `Sandbox.Box` (above).

## Publishing (not done yet)

Coordinates `app.superbased:superbased-sdk` (the group is the reverse of the
`superbased.app` domain, which Maven Central verifies with a DNS TXT record).
Publishing to Maven Central needs: the `app.superbased` namespace verified on
central.sonatype.com, a GPG key to sign every artifact, the `-sources` and
`-javadoc` jars (the build attaches the sources jar; a javadoc jar step is to
add), the POM metadata this `pom.xml` already carries (name, description,
url, licence, developers, scm), and the `central-publishing-maven-plugin`
with a Central portal token held as a CI secret.
