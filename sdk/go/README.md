# superbased SDK for Go

The Go SDK for superbased AI Apps: it sends your LLM app's and agents' traces
to superbased over OpenTelemetry (OTLP/HTTP), screens requests with `Admit`,
records scores and feedback, runs experiments, fetches managed prompts and
reads a trace's cost. It is the Go twin of the Python (`superbased-sdk`) and
TypeScript (`@superbased/sdk`) SDKs: the same features, the same wire and the
same behaviour, checked by the shared cases in
[`sdk/contract/sdk-behaviour-cases.json`](../contract/sdk-behaviour-cases.json).

It is a thin layer over the official
[OpenTelemetry Go SDK](https://opentelemetry.io/docs/languages/go/) and its
OTLP/HTTP exporter: anything it sends, a stock OpenTelemetry exporter can send
too.

## Install

The module is `github.com/superbasedapp/observer/sdk/go` (package
`superbased`), Go 1.25 or newer:

```bash
go get github.com/superbasedapp/observer/sdk/go
```

```go
import superbased "github.com/superbasedapp/observer/sdk/go"
```

## Quick start

```go
ctx := context.Background()
if _, err := superbased.Init(ctx, superbased.Options{ServiceName: "support-bot", Release: "1.4.0"}); err != nil {
	log.Fatal(err) // only a sample rate outside 0..1 is an error
}
defer superbased.Shutdown(ctx) // flush before the process exits

ctx = superbased.PropagateAttributes(ctx, superbased.Attributes{User: "alice", SessionID: "s1", Tenant: "acme"})

v := superbased.Admit(ctx, userMessage, superbased.AdmitOptions{Model: "gpt-5-nano"}) // the model the call runs on
if !v.Allowed {
	return v.Reason
}

err := superbased.WithLLMSpan(ctx, "chat", superbased.LLMOptions{Model: "gpt-5-nano", Provider: "openai"},
	func(ctx context.Context, span trace.Span) error {
		resp, err := callModel(ctx, messages)
		if err != nil {
			return err // recorded once, status ERROR
		}
		superbased.SetContent(span, superbased.Content{Prompt: messages, Response: resp.Text})
		return superbased.SetUsage(span, superbased.Usage{
			InputTokens:     superbased.Int(resp.Usage.PromptTokens), // GROSS: cache reads included
			OutputTokens:    superbased.Int(resp.Usage.CompletionTokens),
			CacheReadTokens: superbased.Int(resp.Usage.CachedTokens),
			ResponseID:      resp.ID,
		})
	})
```

With no settings, spans go to the superbased app on this machine
(`http://127.0.0.1:4318/v1/traces`), or wherever the machine's
[destination](../../docs/sdk/destination.md) setting says once you signed in.

The service name defaults to your main module's name (its last path element,
a `/vN` suffix dropped, from the binary's build info), so most apps need no
`ServiceName`.

### A key without installing Observer

Go has no `setup` command of its own. Run the Node or Python one once in the
project with `--key-only`:

```bash
npx @superbased/sdk setup --key-only
```

(or `uvx superbased-sdk setup --key-only`). You approve once in the browser;
setup writes your own SDK key to a file only your user account can read, and
the Go SDK reads it from there: no environment variable to set and nothing in
the project folder. The key is never printed.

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
setup again). `GetDiagnostics()` shows `credential_source` and `sdk_file`
(`path`, `state`: `absent`, `used`, `unused`, `refused`, `expired` or
`not_read`, and the refused rule in `reason`; never the key).

On a terminal (not under `CI`), the first trace a process exports writes one
line to stderr with its link on the dashboard: `superbased: first trace from
this process: https://.../trajectories?trace=...&service=...&model_calls=any`
(the AI apps Explorer on that trace, every trace shown; the local dashboard's
`/apps/traces?trace=...` when it went to this machine).
`SUPERBASED_FIRST_TRACE_LINK=0` (or `false`, `off`) turns it off.

## Tour

| What | Go |
|---|---|
| Set up, flush, stop | `Init(ctx, Options)`, `Flush(ctx)`, `Shutdown(ctx)`; `CurrentSettings()`, `GetDiagnostics()` |
| Spans | `WithSpan` / `StartSpan` + `EndSpan`, `Observe[T]`; typed `WithLLMSpan`, `WithToolSpan`, `WithRetrieverSpan`, `WithAgentSpan`, `WithEmbeddingSpan` (and `Start…` forms); kinds `KindLLM` … `KindEvaluator` |
| Setters | `SetUsage` (returns an error for a negative count), `SetContent`, `SetInput`, `SetOutput`, `SetToolResult`, `SetDocuments`, `SetRequestParams` |
| Per-request identity | `PropagateAttributes(ctx, Attributes)` / `Identify`, `CurrentAttributes(ctx)` |
| Trace context | `Inject`, `InjectHeader`, `Extract`, `ExtractHeader`, `ContinueTrace`, `CurrentTraceID`, `CurrentSpanID`, `Traceparent` |
| Screening | `Admit(ctx, message, AdmitOptions) Verdict` (never fails; degraded causes `Degraded…`) |
| Scores | `Score(ctx, name, value, ScoreOptions)`, `Feedback(ctx, value, FeedbackOptions)` return a `ScoreResult` |
| Experiments | `RunExperiment(ctx, ExperimentOptions)`, `GetDataset`, `ExperimentGate`; `*ExperimentError`, `*ExperimentGateFailed` |
| Prompts | `GetPrompt(ctx, name, PromptOptions) (*Prompt, error)`, `Prompt.Compile` / `CompileText` / `CompileMessages`, `Prompt.Stamp`; `ErrPromptNotFound`, `ErrPromptFetch`, `*PromptCompileError` |
| Cost | `GetTraceCost(ctx, traceID) (*TraceCost, error)`; `CostSourceLabels`, `IsExactCost` |
| AI gateway | `GatewayBaseURL(provider, upstream)`, `ResolveGateway(provider, GatewayOptions) (GatewayEndpoint, error)`, `GatewayEndpoint.HTTPClient(base)`, `GatewayEndpoint.APIKey()`, `GatewayKey()`; `GatewayTransport(base)` (an `http.RoundTripper` that sends `X-Superbased-User`, `X-Superbased-Service` (on the machine's app lane only), `X-SBO-Request-Id` and `traceparent`, and stamps the answer's request id), `GatewayHeaders(ctx)` (never the service), `GatewayHeadersFor(ctx, url)`, `StampGatewayRequestID`; refusals `*GatewayRefusalError`, `ParseGatewayRefusal`, `GatewayRefusalFromResponse`; see below |
| Plan refusals | `*PlanRefusalError` (`ErrPlanRequired`, `ErrAllowanceExceeded`), `ParsePlanRefusal`; see below |
| Logging | `SetLogger(*slog.Logger)` (default `slog.Default()`) |
| Logs, exceptions, runtime metrics | the `apm` add-on: `apm.Handler(next, ...)`, `apm.WithName`, `apm.RecordPanic(ctx, v)`, `apm.RecordPanics(handler)`; options `Logs`, `Metrics` and the rest below |

Go has no ambient context, so every call that reads the current span, trace
or per-request identity takes a `context.Context`.

Content (prompts, responses, tool arguments) is captured by default; `Mask`
rewrites it before export and `CaptureContent` false drops it, from every
exported span, another library's included. With content off, span errors go
without their text too: an `exception` event keeps `exception.type` and
`exception.escaped` and loses `exception.message` and
`exception.stacktrace`; an ERROR status's description becomes the
exception's type (else `error.type`, else empty), even one your code set;
attributes holding error text, such as `error.message`, are dropped; and an
experiment item's error is posted as the error's type (`*errors.errorString`,
as OpenTelemetry names it), while the result's `Items` keep the message
([details](https://superbased.app/docs/sdk/go#errors-with-content-off)).
`Mask` and `MaxContentChars` never see exception text.

## Where `admit()` checks: the admission route

The admission route is its own setting, separate from where traces go:
`Options.AdmissionRoute`, else `SUPERBASED_ADMISSION_ROUTE`, else the SDK-held file's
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
key, and `Init` returns an error with the next step. The route is logged once
(`superbased: admission route in-sdk (sdk_file)`, then ` - policy v12` once a
policy applies) and stamped on every verdict span (`sbo.admission.route`,
`sbo.admission.route_source`, `sbo.admission.policy_version`).

A machine whose Observer serves no admission check (started with
`--no-dashboard`, or not running) is found out when `Init` asks the machine:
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
key over; set `Options.PolicyKeyPin`, `SUPERBASED_ORG_ID` and `SUPERBASED_BOUND_SERVICE`
(with `SUPERBASED_BOUND_ENVIRONMENT_ID` when the key is bound to an
environment) yourself for a key given by argument or environment. Without
all three the policy is not pulled and every check goes to the organization,
with a warning that names `superbased-sdk setup`. The policy's
`applies_to.services` is matched against the bound app, not the app's own
service name, and the highest policy version accepted is kept next to the
SDK-held file (`sdk-credential.policy-floor`), so a restart never goes back to
an older version. Pass `AdmitOptions.Model`, `Models`, `Provider` and `Tags` so the
policy's model and provider allow-lists and selectors can read them. Under
`in-sdk` the SDK also reports its route and policy state to the organization
(on a change, at most hourly) and draws each finished model call's tokens
from its lease. See the
[destination contract](https://superbased.app/docs/sdk#admission-route).

## Model calls through the AI gateway

The AI gateway is the proxy your app's model calls go through: it prices each
call exactly, holds your app's budgets and applies your organization's model
and admission rules. `ResolveGateway` finds its address, first set wins:

1. `GatewayOptions.URL`;
2. `SUPERBASED_AI_GATEWAY_URL` (the gateway's address, without `/v1`);
3. your organization's address, `<org url>/ai/<upstream>`, when the
   destination is `online`;
4. this machine's app lane (`observer apps lane add`), when the destination
   is `local` or `both`.

It never falls back to the provider itself: with nothing to use it returns an
error matching `ErrGatewayNotConfigured`. The provider is the client family:
`GatewayProviderOpenAI` (the base URL ends in `/v1`),
`GatewayProviderAnthropic` or `GatewayProviderAzureOpenAI`. The upstream
defaults to `openai` or `anthropic`.

```go
ep, err := superbased.ResolveGateway(superbased.GatewayProviderOpenAI, superbased.GatewayOptions{})
if err != nil {
	return err
}
key, err := ep.APIKey()
if err != nil {
	return err // a remote gateway and no SUPERBASED_AI_GATEWAY_KEY
}
opts := []option.RequestOption{option.WithBaseURL(ep.BaseURL), option.WithHTTPClient(ep.HTTPClient(nil))}
if key != "" {
	opts = append(opts, option.WithAPIKey(key)) // SUPERBASED_AI_GATEWAY_KEY
}
client := openai.NewClient(opts...)
```

`ep.APIKey()` is the key rule every SDK shares: the AI gateway key
(`SUPERBASED_AI_GATEWAY_KEY`) for a gateway; `""` on this machine's app lane
or a loopback gateway with no gateway key, so the client keeps sending its
own provider key; and an error with problem `no_key` (matching
`ErrGatewayNotConfigured`) for a remote gateway with no gateway key, so the
provider's key is never sent there.

`ep.HTTPClient` sends the app identity headers, a request id and the
`traceparent` of the span in the request's context, adds `X-SBO-Upstream`
when the address needs it, and follows no redirect. A refusal reads as a
`*GatewayRefusalError` (`ParseGatewayRefusal`, or `GatewayRefusalFromResponse`
on an `*http.Response`): `errors.Is` matches `ErrBudgetExceeded` (402),
`ErrModelNotAllowed`, `ErrAdmissionDenied` (403), `ErrGatewayQuotaExceeded`
(429) and, through its `PlanRefusal`, `ErrPlanRequired` or
`ErrAllowanceExceeded`. `Budget` names the cap a 402 hit, `RequestID` the
gateway's request id and `RetryAfter` the Retry-After header.

## When the plan does not include AI Apps

The organization's AI Apps gateway refuses ingest when its plan does not
include AI Apps (HTTP 403 `plan_required`) or this month's allowance is used
up (HTTP 429). The SDK reads that answer as a `*PlanRefusalError`.
`errors.Is(err, ErrPlanRequired)` matches the first and
`errors.Is(err, ErrAllowanceExceeded)` the second. `Message` says why, and
`UpgradeURL` is where the organization's billing owner changes the plan. It
also has `Kind`, `Code`, `Status`, `Capability`, `Plan` (the plan in force),
`Allowance`, `Plans` (the plans that include more), and on a 429 `Quota` and
`RetryAfter`.

- `GetPrompt`, `GetDataset` and `RunExperiment` return the error they always
  return (one wrapping `ErrPromptFetch`, an `*ExperimentError`), and it now
  also wraps the `*PlanRefusalError`, so `errors.As` finds it and existing
  checks still match.
- The calls that never fail carry it: `ScoreResult.PlanRefusal`,
  `Verdict.PlanRefusal` (from `Admit`) and `ExperimentResult.PlanRefusal`.
  `GetTraceCost` returns nil, as for any failed read.
- Export never fails a caller. A refused export shows in
  `GetDiagnostics().PlanRefusal` (`PlanRefusalAt` says when), and the SDK logs
  one warning line a minute with the message and the upgrade URL. The last
  refusal of any call is kept there. On export, `RetryAfter` is not known (the
  OTLP exporter keeps the body but not the headers).

```go
_, err := superbased.GetPrompt(ctx, "support-reply", superbased.PromptOptions{})
var refusal *superbased.PlanRefusalError
if errors.As(err, &refusal) {
	log.Printf("%s (%s)", refusal.Message, refusal.UpgradeURL)
}
```

`ParsePlanRefusal(status, body, header)` reads a refusal from any HTTP
answer, and returns nil for anything else.

## Sandboxes (beta)

Run code your app or its model wrote in a sandbox, not on your machine. This
is beta and off by default on the node: a person turns on the
`apps.sandbox` component and a sandbox backend. The node picks the backend;
the API names none.

A person mints the app's token with
`observer apps sandbox token mint <name>` (or on the dashboard). It is shown
once. The app reads it from `SUPERBASED_APP_TOKEN` (or
`SandboxOptions.AppToken`); an app never asks for a token itself. The node is
`SUPERBASED_NODE_URL`, else `http://127.0.0.1:8081`, and it must be this
machine (`127.0.0.1`, `::1` or `localhost`): any other address fails with
`node_not_loopback` before a call is made, so the token never leaves the
machine.

```go
sb := superbased.NewSandboxClient(superbased.SandboxOptions{})
box, err := sb.Create(ctx, superbased.SandboxCreateOptions{Profile: "py-data", TTLSeconds: 600})
if err != nil {
	return err
}
defer box.Stop(ctx)
_, err = box.WriteFiles(ctx, []superbased.SandboxFile{{Path: "main.py", Text: "open('out.txt','w').write(str(6*7))"}})
r, err := box.Run(ctx, superbased.SandboxArgv("python3", "main.py"), superbased.SandboxRunOptions{
	Env: map[string]string{"GREETING": "hi"}, // this run only
})
f, err := box.ReadFile(ctx, "out.txt", 0) // f.Data, f.Size: the whole file
_, err = box.Extend(ctx, superbased.SandboxExtendOptions{TTLSeconds: 900})

one, err := sb.RunCode(ctx, "print(42)", superbased.SandboxRunCodeOptions{Runtime: "python"})
fmt.Print(one.Stdout)
```

The sandbox types carry a `Sandbox` prefix (`SandboxBox`, `SandboxBoxInfo`,
`SandboxCreateOptions`, `SandboxExtendOptions`, `SandboxRunOptions`,
`SandboxRunCodeOptions`, `SandboxRunResult`, `SandboxRunEvent`,
`SandboxFileContent`, `SandboxArgv`, `SandboxCode`), and so does the token
variable's name, `SandboxAppTokenEnv`, so they do not collide with the rest of
the package.

`RunStream` gives each stdout and stderr chunk to a callback as it comes and
answers the whole result. `ReadFile` answers the whole file: the node never
cuts one, and a file over the asked maximum (default and ceiling 4 MiB) is
refused with `too_large` (HTTP 413). A result's `ExitCode` is -1 when no exit
status was read (the command never started). A create waits up to 6 minutes
(a cold image pull is slow) and a run its wall-clock limit (600 s when none is
given) plus 60 s.

A refused or failed call returns a `*superbased.SandboxError` with `Code`,
`Status` and `Message`: the node's own code (`sandbox_off`, `quota_exceeded`,
`lifetime_cap`, `not_found` for a box that is gone, `too_large`, ...), or
`no_app_token`, `node_not_loopback`, `node_unreachable` (start Observer with
`observer start`), `timeout` (the SDK's own wait ran out), `bad_request` (an
environment name a command cannot take) and `sandbox_unsupported` (an older
Observer). The token is only sent in the `Authorization` header and never
appears in an error.

## Logs, exceptions and runtime metrics

The SDK can also send your app's own log records, the errors it logs and a
small set of Go runtime metrics. All three are off until you turn them on,
and they go only to your organization's gateway (destination `online` or
`both`), never to the superbased app on your machine. The full rules are in
[Logs, exceptions and runtime metrics](../../docs/sdk/logs-and-metrics.md).

They come from a small add-on module, `apm`, so the core gains no
dependency:

```bash
go get github.com/superbasedapp/observer/sdk/go/apm
```

```go
import (
	"log/slog"
	"os"

	superbased "github.com/superbasedapp/observer/sdk/go"
	"github.com/superbasedapp/observer/sdk/go/apm"
)

settings, err := superbased.Init(ctx, superbased.Options{Logs: "trace", Metrics: "runtime"})
// handle err, keep settings for Shutdown
slog.SetDefault(slog.New(apm.Handler(slog.NewTextHandler(os.Stderr, nil))))
```

Wrap the handler your app writes with, here a text handler on stderr. Do not
wrap `slog.Default().Handler()`: Go's default handler writes through the `log`
package, which `slog.SetDefault` points back at the new handler, so the app
would hang on its first log line. Given that handler, `apm.Handler` uses a
text handler on stderr instead and says so in one line.

Importing `apm` registers it with the core. Without it, `Init` sends traces
only and `GetDiagnostics().Collectors` says `addon_missing` with the
install command.

- **Logs.** `apm.Handler` wraps your own `slog.Handler`. Your records still
  go where they went; the ones the log mode selects also go to the gateway.
  `apm.WithName("billing")` sets the logger name (the default is the service
  name). A record logged inside a sampled span carries its trace and span.
- **Errors.** An attribute whose value is an `error` gives the record
  `exception.type` (the error's Go type) and `exception.message`; the code
  location of the log call groups it.
- **Panics.** Go has no hook for a panic nobody recovers. Call
  `apm.RecordPanic(ctx, v)` with the value `recover` returned: it sends an
  ERROR record with the panic's type, message and stack, grouped on the frame
  that panicked. The stack's argument values are left out (`(...)`). With
  `CaptureContent` off the message is not sent, and the stack never holds the
  panic's value.
- **Handler panics.** `net/http` recovers a handler's panic and closes the
  connection, so the server span ends with no status and no route, as if the
  request had succeeded. Wrap the handler inside the one that starts the
  span, `otelhttp.NewHandler(apm.RecordPanics(mux), "server")`: a panic then
  marks the span as an error, names it after the route the mux matched,
  goes through `RecordPanic`, and panics again so `net/http` handles it as
  before.
- **Runtime metrics.** CPU time, resident memory (Linux), heap in use, the
  memory limit (only when one is set with `GOMEMLIMIT` or
  `debug.SetMemoryLimit`), goroutines, and GC count and pause, every
  `MetricsInterval`. Numbers only: never the command line, the executable
  path or the user.

The add-on also routes OpenTelemetry Go's global logger and error handler to
the SDK's own log lines (`superbased: otel: ...`) while logs are on, so a
failed export cannot log, export and loop. It sends at most `LogRate`
records a minute, keeping a fifth of the burst for ERROR and above (records
below ERROR stop at that reserve), the same message once a minute (once per
trace inside a sampled trace), at most 2,048 waiting, and one `superbased`
warning a minute that names each cause of a drop.

`GetDiagnostics()` shows `logs`, `metrics`, each collector's state
(`on`, `off`, `addon_missing`, `not_online`, `signal_refused`, `paused`,
`serverless_off`, `unavailable`), `logs_exported`, `logs_dropped` by reason
and the failed exports. A key without the `logs` or `metrics` signal, or an
organization that turned the signal off, is said once and sends nothing. When
the logs reach their share of the monthly allowance the SDK pauses logs until
the time the gateway gives, and traces keep flowing.

## Settings

Every option resolves as: the `Options` field, then the `SUPERBASED_*`
variable, then the standard `OTEL_*` variable where one exists, then (only
`Destination`) the machine's default, then the built-in default. A pointer
field (`*bool`, `*int`, `*float64`) is one whose zero value is a real choice:
set it with `superbased.Bool`, `Int` or `Float`.

| Option | Environment | Default |
|---|---|---|
| `Destination` | `SUPERBASED_DESTINATION` | the SDK-held key file's choice, else the machine's default, else `local` |
| `OrgURL` | `SUPERBASED_ORG_URL` | the `gateway_url` line of the machine's credential file, else of the SDK-held key file |
| `APIKey` | `SUPERBASED_API_KEY` | the machine's credential file (unix file rules), else the SDK-held key file (`SUPERBASED_CREDENTIAL_FILE` moves it) |
| `NodeURL` | `SUPERBASED_NODE_URL` | `http://127.0.0.1:8081` (only a loopback address is asked) |
| `Discover` | `SUPERBASED_DISCOVER` | on (500 ms, one attempt) |
| `Endpoint` | `SUPERBASED_OTLP_ENDPOINT`; for `local` also `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT` + `/v1/traces` | the machine's receiver, else `http://127.0.0.1:4318/v1/traces` |
| `Headers` | `SUPERBASED_OTLP_HEADERS` (for `local` also `OTEL_EXPORTER_OTLP_[TRACES_]HEADERS`) | none |
| `ServiceName` | `SUPERBASED_SERVICE_NAME`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | the main module's name, else `custom-app` (`service_name_source` in diagnostics: `argument`, `env`, `manifest` or `default`) |
| `Tenant`, `User`, `SessionID` | `SUPERBASED_TENANT`, `SUPERBASED_USER`, `SUPERBASED_SESSION_ID` | none |
| `Release`, `Environment` | `SUPERBASED_RELEASE`, `SUPERBASED_ENVIRONMENT` | none |
| `Tags`, `Metadata` | `SUPERBASED_TAGS` (comma list), `SUPERBASED_METADATA` (`k=v,k2=v2`) | none |
| `CaptureContent` | `SUPERBASED_CAPTURE_CONTENT` | on |
| `MaxContentChars` | `SUPERBASED_MAX_CONTENT_CHARS` | 8000 |
| `SampleRate` | `SUPERBASED_SAMPLE_RATE`, `OTEL_TRACES_SAMPLER` + `_ARG` | 1 (a bad env value is ignored and named in a warning) |
| `ShouldExport`, `Mask` | code only | none |
| `ExportTimeout` | `SUPERBASED_EXPORT_TIMEOUT_MS`, `OTEL_EXPORTER_OTLP_[TRACES_]TIMEOUT` | 5 s |
| `ShutdownTimeout` | `SUPERBASED_SHUTDOWN_TIMEOUT_MS` | 2 s |
| `APITimeout` | `SUPERBASED_API_TIMEOUT_MS` | 5 s |
| `PromptCacheTTL` | `SUPERBASED_PROMPT_CACHE_TTL_MS` | 60 s |
| `Quiet` | `SUPERBASED_QUIET` | on |
| `Console` | `SUPERBASED_CONSOLE` | off |
| `Exporter`, `Exporters`, `TracerProvider` | code only | the OTLP/HTTP exporter; the global provider |
| `Logs` | `SUPERBASED_LOGS` | `off` (`errors`, `trace` or `all`; needs `apm`) |
| `LogLevel` | `SUPERBASED_LOG_LEVEL` | the mode's floor (`errors` ERROR, `trace` INFO, `all` WARN); in `errors` it can only raise it |
| `LogRate` | `SUPERBASED_LOG_RATE` | 100 records a minute, bursts to twice that |
| `LogBodyMaxChars` | `SUPERBASED_LOG_BODY_MAX_CHARS` | 4096 (256 to 8000) |
| `LogAttributes` | `SUPERBASED_LOG_ATTRIBUTES` | off (on: slog attributes, at most 32, each up to 512 characters; never with `CaptureContent` off) |
| `Metrics` | `SUPERBASED_METRICS` | `off` (`runtime`; needs `apm`; off in serverless when set only by env) |
| `MetricsInterval` | `SUPERBASED_METRICS_INTERVAL_MS` | 60 s (10 s to 10 minutes) |

`Admit` also reads `SUPERBASED_ADMISSION_ENDPOINT` and
`SUPERBASED_ADMISSION_FAIL_CLOSED`. `SUPERBASED_FIRST_TRACE_LINK=0` turns the
first-trace line off.

## Development

```bash
cd sdk/go
go vet ./...
go test -race ./...   # runs every section of sdk/contract/sdk-behaviour-cases.json
```

The tests read the shared contract files from `../contract`
(`SUPERBASED_CONTRACT_DIR` overrides it); `TestEverySectionHasARunner` fails
when the case file gains a section with no Go runner.

The `apm` add-on is its own module, so `./...` above leaves it out:

```bash
cd sdk/go/apm
go vet ./...
go test -race ./...
```

`sdk/contract/collector-cases.json` is split between the two:
`collectors_test.go` in each module runs the sections it owns, and
`TestCollectorSectionsHaveGoRunners` fails when a section that names Go has
no runner. `installweight_test.go` is the no-bloat gate: the core may not
gain a module, a program that only calls `Init` stays under the size ceiling,
and the add-on adds only modules on its allowed list and keeps the core's
OpenTelemetry version.

## Changelog

### 0.6.0

- Span errors with content off. With `CaptureContent` false, exported spans
  no longer carry error text, another library's spans included. An
  `exception` event keeps `exception.type` and `exception.escaped` and loses
  `exception.message` and `exception.stacktrace`. An ERROR status's
  description becomes the exception's type (else `error.type`, else
  empty), and that includes a description your own code set. Attributes
  holding error text, such as `error.message`, are dropped. An experiment
  item's error is posted as its type; the result's `Items` keep the
  message. If you read status descriptions from exported spans with content
  off, expect the type where the message was. With content on spans are
  sent as before.
- A span the content rules cannot process (one whose methods panic) is sent
  without its content attributes and events, and with content off without
  status text or error-text attributes, counted in `mask_errors`. Before,
  the panic reached the code that ended the span.
- Logs, logged errors, recovered panics and Go runtime metrics, sent to the
  organization's gateway (`/v1/logs`, `/v1/metrics`). New options `Logs`,
  `LogLevel`, `LogRate`, `LogBodyMaxChars`, `LogAttributes`, `Metrics`,
  `MetricsInterval` and their `SUPERBASED_*` variables; all off by default.
- The new add-on module `github.com/superbasedapp/observer/sdk/go/apm`
  carries the `slog` handler, `RecordPanic` and runtime metrics. The core
  gains no dependency. Use the add-on of the same release as the core: it
  is tagged `sdk/go/apm/v<x.y.z>` beside `sdk/go/v<x.y.z>` and requires
  that core.
- `GetDiagnostics()` gains the collectors' states and counts.

### 0.2.0 (not yet published)

- The SDK reads the SDK-held key file `setup --key-only` writes (paths and
  rules above): its destination is used after `SUPERBASED_DESTINATION` and
  before the machine's default (`destination_source` `sdk_file`), and its key
  after the machine's own (`credential_source` `sdk_file`). Windows reads this
  file under its own rule; the machine's sign-in file is still not read on
  Windows.
- The service name defaults to the main module's name instead of
  `custom-app`. An app that relied on `custom-app` appears as a new service:
  set `ServiceName` (or `SUPERBASED_SERVICE_NAME`) to keep the old one.
- One first-trace line on stderr with the dashboard link, on a terminal
  only.
- Also in 0.2.0: the AI gateway helpers and the plan refusals (above).
- Sandboxes (beta): `NewSandboxClient` and `SandboxBox` (above).

Licence: Apache-2.0 (`LICENSE`, `NOTICE`).
