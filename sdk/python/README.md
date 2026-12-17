# superbased SDK for Python

Traces, scores, prompts and experiments for LLM apps and agents, on standard
OpenTelemetry. Send to the superbased app on your own machine while you
develop, to your organization's gateway in production, or to both.

Distribution `superbased-sdk`, import `superbased_sdk`. Apache-2.0. Python 3.9
to 3.13.

- Guides: [superbased.app/docs/sdk/python](https://superbased.app/docs/sdk/python)
  (tracing, destinations, auto-instrumentation, scores and experiments,
  prompts, cost, versioning).
- The same API in TypeScript:
  [superbased.app/docs/sdk/typescript](https://superbased.app/docs/sdk/typescript).

## One command: `setup`

In the project folder:

```bash
uvx superbased-sdk setup          # or: pipx run superbased-sdk setup
                                  # or: pip install superbased-sdk && python -m superbased_sdk setup
```

`setup` finds the model libraries the project uses, installs the SDK with
their extras (with the project's own tool: uv, poetry, pdm, pipenv or pip),
and sets up where traces go:

- **Online** (no Observer on this computer, or `--online`): it prints a link
  and a code; sign in (or sign up) in the browser, check the code and click
  Approve. Your own SDK key goes straight into a file only your user can
  read (below); it is never printed. Traces need this SDK key, and nothing
  else.
- **This computer** (Observer running, or `--local`): with AI Apps off it asks
  y/N on a terminal, or opens the dashboard's Turn on page when an agent runs
  it.

It then sends one hello span, waits for it to arrive, prints a link to it,
and prints the one line to add to the app: `import superbased_sdk;
superbased_sdk.init()`. It never edits your source files and never installs
Observer. `--json` writes one JSON document for agents (its `phases[]`,
then the result or the `error.code`; `setup --help` lists the codes);
`--dry-run` says what setup would do and sends nothing; `--status` says what
is configured; `--forget` revokes the stored key and removes its file;
`--online --replace` gets a new key and revokes the old one; `--key-only`
only gets the key and sends the hello (for a Go or Java project, whose SDKs
read the same file).
Exit codes: 0 the trace arrived, 1 an unexpected error, 2 waiting for you
(declined, expired, not clicked: run it again), 3 refused (the plan, the
membership), 4 the environment (no supported project, the install failed,
a self-hosted organization), 5 sent but not seen within 60 s.

The same command reads from your organization with the key setup keeps:
`whoami`, `doctor`, `traces list|show|tail`, `admit`, `cost`, `budget` and
`prompts`, each with `--json` (`superbased-sdk --help`;
[the SDK's command line](https://superbased.app/docs/sdk/cli)).

## Install

```bash
pip install superbased-sdk
```

`init()` instruments every model library whose extra is installed (below),
when the SDK owns the tracer provider; a framework the app has not imported
yet is instrumented on its first import. The instrumentation is an extra:

```bash
pip install "superbased-sdk[openai]"  # also [anthropic], [langchain] (LangGraph too), [mcp], [gemini],
                                      # [bedrock], [llama-index], [crewai], [pydantic-ai], [openai-agents], [all]
```

Runtime metrics (CPU, memory, threads, open files, garbage collection) need
the `apm` extra, on Python 3.10 or later. `[all]` does not include it. Logs
and exceptions need no extra.

```bash
pip install "superbased-sdk[apm]"
```

## Quick start

```python
import superbased_sdk as sb

sb.init()                                # once at startup; idempotent: traces every installed model library

def handle(request):
    with sb.propagate_attributes(user=request.user_id, session_id=request.chat_id):
        with sb.agent_span("support"):
            with sb.llm_span("answer", model="gpt-4o", provider="openai",
                             prompt=[{"role": "user", "content": request.text}]) as s:
                resp = client.chat.completions.create(...)
                sb.set_usage(s, input_tokens=resp.usage.prompt_tokens,
                             output_tokens=resp.usage.completion_tokens,
                             cache_read_tokens=resp.usage.prompt_tokens_details.cached_tokens,
                             response_id=resp.id, response=resp.choices[0].message.content)
            return resp, sb.get_current_trace_id()   # hand the trace id to the browser

# later, when the user clicks thumbs-up:
sb.feedback(True, trace_id=trace_id_from_browser)

sb.shutdown()    # flush before a short-lived process exits
```

On your own machine, turn on "Your apps" in the superbased dashboard Settings
(or set `[observability] enabled = true` in `~/.observer/config.toml`): it
receives spans on `127.0.0.1:4318`, the SDK's default.

## What is in the box

| Area | Functions |
|---|---|
| Setup | `init`, `flush`, `shutdown`, `settings`, `diagnostics` |
| Spans | `span`, `observe` (functions, async, generators), `llm_span`, `tool_span`, `retriever_span`, `agent_span`, `embedding_span` |
| Span data | `set_usage` (incl. cache and reasoning tokens), `set_content`, `set_input`, `set_output`, `set_tool_result`, `set_documents`, `set_request_params` |
| Per request | `propagate_attributes`, `identify`, `get_current_attributes` |
| Trace context | `inject`, `extract`, `continue_trace`, `get_current_trace_id`, `get_current_span_id`, `get_traceparent` |
| Auto-instrumentation | `instrument`, `uninstrument` (OpenAI, Anthropic, LangChain / LangGraph, MCP, Gemini / Vertex AI, Bedrock, LlamaIndex, CrewAI, Pydantic AI, OpenAI Agents) |
| Scores | `score`, `feedback`, `async_score`, `async_feedback` |
| Experiments | `run_experiment`, `async_run_experiment`, `get_dataset`, `Evaluation` |
| Prompts | `get_prompt`, `async_get_prompt`, `Prompt.compile` |
| Admission | `admit` |
| Logs and metrics | `init(logs=..., metrics=...)`: your `logging` records, uncaught exceptions and runtime metrics, sent to your organization's gateway (see below) |
| Cost | `get_trace_cost`, `async_get_trace_cost` (each span's `cost_source`: gateway exact, proxy exact, computed, reported or unpriced) |
| AI gateway | `openai_client`, `anthropic_client`, `gateway_base_url`, `gateway_endpoint`, `gateway_key` (point a model client at the AI gateway; see below); `parse_gateway_refusal`, `gateway_refusal`, `GatewayRefusalError`; `gateway_event_hooks`, `async_gateway_event_hooks`, `GatewayAuth`, `gateway_headers`, `stamp_gateway_request_id` (send the app's end user, service and trace context to the AI gateway, and record its request id) |

Nothing on the tracing path raises into your app: export failures are counted
(`sb.diagnostics()`) and summarized in at most one `superbased_sdk` log line a
minute. Content (prompts, responses, tool arguments) is captured by default;
`mask=` rewrites it before it leaves the process and `capture_content=False`
drops it. With content off, span errors go without their text too: an
exception keeps its type, an ERROR status's description becomes that type
(even one your code set), and a stack trace goes without messages or not at
all ([details](https://superbased.app/docs/sdk/python/tracing#errors-with-content-off)).
`mask` never sees exception text.

## Sandboxes for your app

Run code your app or its model wrote in a sandbox on the machine's sandbox
node, not on the machine itself: `sandbox.create()`, `box.write_files()`,
`box.run()` (whole or `stream=True`), `box.read_file()`, `box.stop()`, or
one-shot `sandbox.run_code()`. Ask once for an app token with
`request_app_token("name")`, have a person approve it on the dashboard
(Terminals > Sandboxes > Apps) and set `SUPERBASED_APP_TOKEN`. See
[Sandboxes for your app](https://github.com/superbasedapp/observer/blob/main/docs/sdk/sandbox.md).

## Settings

Every option is an `init()` argument and an environment variable. An explicit
argument wins, then the `SUPERBASED_*` variable, then the standard
OpenTelemetry variable, then (for the destination) this machine's default,
then the built-in default. Durations are seconds in Python and milliseconds
in the environment. `sb.settings()` returns what was resolved;
`sb.diagnostics()` shows where data goes and why.

| `init()` argument | Environment | Default |
|---|---|---|
| `destination` | `SUPERBASED_DESTINATION` (`local`, `online`, `both`) | the SDK-held key file's choice, else this machine's default, else `local` |
| `org_url` (the gateway) | `SUPERBASED_ORG_URL` | the address in this machine's SDK key file after sign-in, else the SDK-held key file's |
| `api_key` (the SDK credential) | `SUPERBASED_API_KEY` | this machine's credential file after sign-in, else the SDK-held key file `setup` wrote |
| `node_url` (this machine's dashboard API) | `SUPERBASED_NODE_URL` | `http://127.0.0.1:8081` |
| `discover` (ask this machine for its default) | `SUPERBASED_DISCOVER` | on |
| `endpoint` (the local OTLP receiver) | `SUPERBASED_OTLP_ENDPOINT`, then (destination `local` only) `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT` + `/v1/traces` | `http://127.0.0.1:4318/v1/traces` |
| `headers` | `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TRACES_HEADERS` (destination `local` only), `SUPERBASED_OTLP_HEADERS` | none |
| `service_name` | `SUPERBASED_SERVICE_NAME`, `OTEL_SERVICE_NAME`, `service.name` in `OTEL_RESOURCE_ATTRIBUTES` | the project's own name (`[project] name` or `[tool.poetry] name` of the nearest `pyproject.toml` above the entry script), else the entry script's folder, else `custom-app` (`diagnostics()["service_name_source"]`) |
| `instrument` (`"auto"`, `"off"` or a list of targets) | `SUPERBASED_INSTRUMENT` | `auto`: every installed target when the SDK owns the provider; never `openai-agents` unless named; nothing when the app registered its own provider (`diagnostics()["instrumented"]`) |
| (the SDK-held key file `setup` writes) | `SUPERBASED_CREDENTIAL_FILE` | `$XDG_CONFIG_HOME` or `~/.config` `/superbased/sdk-credential`; Windows `%LOCALAPPDATA%\superbased\sdk-credential` |
| (the first-trace line) | `SUPERBASED_FIRST_TRACE_LINK` (`0`, `false` or `off` turns it off) | on, only on a terminal and not under `CI` |
| (resource attributes) | `OTEL_RESOURCE_ATTRIBUTES` | none |
| `user`, `session_id`, `tenant` | `SUPERBASED_USER`, `SUPERBASED_SESSION_ID`, `SUPERBASED_TENANT` | none |
| `release`, `environment` | `SUPERBASED_RELEASE`, `SUPERBASED_ENVIRONMENT` | none |
| `tags`, `metadata` | `SUPERBASED_TAGS` (`a,b`), `SUPERBASED_METADATA` (`k=v,k2=v2`) | none |
| `sample_rate` (0..1, head sampling) | `SUPERBASED_SAMPLE_RATE`, `OTEL_TRACES_SAMPLER` + `OTEL_TRACES_SAMPLER_ARG` | 1.0 |
| `capture_content` | `SUPERBASED_CAPTURE_CONTENT` (legacy `OBSERVER_CAPTURE_CONTENT`) | on |
| `max_content_chars` (0 = no clip) | `SUPERBASED_MAX_CONTENT_CHARS` | 8000 |
| `export_timeout` | `SUPERBASED_EXPORT_TIMEOUT_MS`, `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT`, `OTEL_EXPORTER_OTLP_TIMEOUT` | 5 s |
| `shutdown_timeout` (bounds flush and shutdown) | `SUPERBASED_SHUTDOWN_TIMEOUT_MS` | 2 s |
| `api_timeout` (scores, prompts, experiments) | `SUPERBASED_API_TIMEOUT_MS` | 5 s |
| `prompt_cache_ttl` | `SUPERBASED_PROMPT_CACHE_TTL_MS` | 60 s |
| `gateway_request_id` (stamp the AI gateway's `X-SBO-Request-Id` on the span that made the call) | `SUPERBASED_GATEWAY_REQUEST_ID` | on |
| `quiet` (keep exporter warnings out of your logs) | `SUPERBASED_QUIET` | on |
| `console` (also print spans) | `SUPERBASED_CONSOLE` | off |
| `logs` (`off`, `errors`, `trace`, `all`) | `SUPERBASED_LOGS` | `off` |
| `log_level` (`TRACE` ... `FATAL`) | `SUPERBASED_LOG_LEVEL` | the mode's: `ERROR` for `errors`, `INFO` for `trace`, `WARN` for `all` |
| `log_rate` (records a minute, bursts to twice that; a fifth of the burst is kept for ERROR and above) | `SUPERBASED_LOG_RATE` | 100 |
| `log_body_max_chars` (256 to 8000) | `SUPERBASED_LOG_BODY_MAX_CHARS` | 4096 |
| `log_attributes` (send `extra` fields; never with `capture_content=False`) | `SUPERBASED_LOG_ATTRIBUTES` | off |
| `metrics` (`off`, `runtime`; needs `[apm]`) | `SUPERBASED_METRICS` | `off` |
| `metrics_interval` (10 to 600 s) | `SUPERBASED_METRICS_INTERVAL_MS` | 60 s |
| `should_export(span) -> bool`, `mask(value, key) -> value` | code only | none |
| `exporter`, `tracer_provider` | code only | OTLP/HTTP; the global provider |

`admit()` takes `endpoint` (`SUPERBASED_ADMISSION_ENDPOINT`), `org_url`,
`api_key`, `timeout` (the server-advertised one, else 12 s) and `fail_closed`
(`SUPERBASED_ADMISSION_FAIL_CLOSED`, off). Without them it follows the
destination: the gateway for `online` / `both`, else this machine. Re-recording
the instrumentation fixtures uses `SUPERBASED_RECORD_FIXTURES=1` (tests only).

### Logs, exceptions and runtime metrics

Off by default. With `logs=` on, `init()` reads each record that reaches the
root `logging` logger, without adding a handler there, and catches uncaught
exceptions (`sys.excepthook`, `threading.excepthook`); your own logging
setup, handlers and hooks keep working as before. With
`metrics="runtime"` and the `apm` extra, it sends a few process metrics every
minute. All of it goes only to your organization's gateway (destination
`online` or `both`). The root logger passes `WARNING` and above unless your
app lowers it, so set your level for `trace` mode's `INFO` records. See
[Logs, exceptions and runtime metrics](https://github.com/superbasedapp/observer/blob/main/docs/sdk/logs-and-metrics.md)
and the [Python details](https://github.com/superbasedapp/observer/blob/main/docs/sdk/python/logs-and-metrics.md).

### The SDK-held key file

`setup` stores the member's SDK key in one file per user, outside any
project: the key line, then `gateway_url`, `destination`, `dashboard_url` and
`expires_at`. The SDK reads it itself (no environment variable), only when it
is a regular file owned by this user and readable by nobody else (on Windows:
under the user's own `%LOCALAPPDATA%`, owned by the user, no link or
junction). The key expires after 90 days; the SDK warns from 14 days before,
and `uvx superbased-sdk setup` gets a new one. A computer whose Observer is
signed in keeps using Observer's key, and the file is reported as unused.

### The first-trace line

On a terminal, once per process, the SDK writes one line to stderr after the
app's first trace is exported: `superbased: first trace from this process:
<link>` (the dashboard on this computer, or the online one when the key file
names it). Never under `CI`; `SUPERBASED_FIRST_TRACE_LINK=0` turns it off.

## Pre-flight check: `admit()`

```python
v = sb.admit(user_message, model="gpt-5-nano")  # user / session come from propagate_attributes
if not v.allowed:
    return v.reason
```

Pass `model=` (and `models=[...]` for a fallback list) as the model the app is
about to call: a policy that allows only some models (`allow.models`) refuses
a check that names none.

It never raises. When no decision can be obtained it admits by default; pass
`fail_closed=True` to deny. `v.degraded` says why a verdict is not a clean
decision (`admission-unavailable`, `client-timeout`, `client-transport`,
`client-http-error`, `client-bad-response`). Inside a span the verdict is
recorded on it (`sbo.admission.*`).

## Output guardrails: `admit_output()`

`admit()` checks what the user sends; `admit_output()` checks what the model
answers, before you show it. It sends the answer to your organization's
`<org_url>/v1/sdk/admit/output`, which decides with the organization's output
guardrails (its published `admission.output` policy, set on the dashboard's
Policies > Admission > Output guardrails), the same engine and judge the AI
gateway runs on answers it streams.

```python
answer = call_model(prompt)
v = sb.admit_output(answer, model="gpt-5", session="s1")
if not v.allowed:
    return "Sorry, I can't share that answer."
return v.redacted_text if v.decision == "redact" else answer
```

- Use it when your app calls the model provider itself. Model calls made
  through the organization's AI gateway are checked there as they stream.
- `decision` is `allow`, `flag`, `redact` (show `redacted_text`) or `deny`.
  Under `observe` the organization records what it would decide and
  `allowed` stays true. `mode == "off"`: no output guardrails are in force.
- Goes to the organization only: `endpoint`, else `org_url`, else the org
  `init()` sends traces to, else `SUPERBASED_ORG_URL`; the key is `api_key`,
  `init()`'s, or `SUPERBASED_API_KEY`. With no organization nothing is called
  and `degraded` is `route_not_configured`.
- Never raises. With no decision it releases the answer, unless
  `fail_closed=True` (`SUPERBASED_OUTPUT_FAIL_CLOSED=1`). `dry_run=True`
  decides without recording. The verdict is recorded content free (the
  answer's SHA-256) with direction `output`.
- Text only. The route judges the answer's text: a criterion that targets
  tool calls (`target: "tool_calls"`) never runs here, and one that targets
  `both` judges the text alone. Tool calls are checked only on answers that
  stream through the organization's AI gateway.
- At most 512 KiB of request body (`sb.OUTPUT_CHECK_MAX_BODY_BYTES`), counted
  in UTF-8 bytes: the answer, its JSON escaping and the identifiers. The SDK
  measures the body before sending it and, over the cap, makes no call: the
  answer is withheld, `degraded == "output-too-large"`
  (`sb.OUTPUT_TOO_LARGE`), even when `fail_closed` is false, because an
  answer too large to check is not shown unchecked. A server that answers
  HTTP 413 gets the same result. `release_too_large=True`
  (`SUPERBASED_OUTPUT_RELEASE_TOO_LARGE=1`) releases it instead, except under
  `fail_closed`, which always wins. To check a longer answer, check it in
  parts.
- A proxy in front of the org server with a lower request body limit (an
  ingress, a load balancer, a WAF) refuses or resets a smaller body before
  the route reads it. The SDK sees a transport failure and releases the
  answer unless `fail_closed` is true: ask your operator to allow at least
  512 KiB on `/v1/sdk/admit/output`, or set `fail_closed`.
- Against a server older than v1.49.0 (no output route) the check gets
  HTTP 404: `degraded == "admission-unavailable"`, and the answer is
  released unless `fail_closed`. Set `fail_closed` if an unchecked answer
  must never be shown while servers are upgraded.
- Streamed answers: check the whole text once the stream ends and hold the
  stream until then for a guarantee; or check the text so far every N
  characters with `dry_run=True`, stop on a deny, and check the full text
  once more at the end (anything sent before a deny has been seen). A
  `redact` is `allowed` but cannot rewrite what was already sent: per
  chunk, stop on `not v.allowed or v.decision == "redact"`, and send
  `v.redacted_text` only when nothing was sent yet; never release the
  original on a redact. The TypeScript README shows both flows.

## Where `admit()` checks: the admission route

The admission route is its own setting, separate from where traces go:
`admission_route=`, else `SUPERBASED_ADMISSION_ROUTE`, else the SDK-held file's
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
key, and `init()` raises with the next step. The route is logged once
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
key over; set `policy_key_pin=`, `SUPERBASED_ORG_ID` and `SUPERBASED_BOUND_SERVICE`
(with `SUPERBASED_BOUND_ENVIRONMENT_ID` when the key is bound to an
environment) yourself for a key given by argument or environment. Without
all three the policy is not pulled and every check goes to the organization,
with a warning that names `superbased-sdk setup`. The policy's
`applies_to.services` is matched against the bound app, not the app's own
service name, and the highest policy version accepted is kept next to the
SDK-held file (`sdk-credential.policy-floor`), so a restart never goes back to
an older version. Pass `model=`, `models=`, `provider=` and `tags=` on `admit()` so the
policy's model and provider allow-lists and selectors can read them. Under
`in-sdk` the SDK also reports its route and policy state to the organization
(on a change, at most hourly) and draws each finished model call's tokens
from its lease. See the
[destination contract](https://superbased.app/docs/sdk#admission-route).

## Model calls through the AI gateway

The AI gateway is the proxy your app's model calls go through: it prices each
call exactly, holds your app's budgets and applies your organization's model
and admission rules. `openai_client()` and `anthropic_client()` build a client
pointed at it:

```python
import superbased_sdk as sb

sb.init(service_name="support-bot")
client = sb.openai_client()  # the key: SUPERBASED_AI_GATEWAY_KEY
reply = client.chat.completions.create(model="gpt-5-nano", messages=messages)
```

The address is resolved first set wins: `url=`, then
`SUPERBASED_AI_GATEWAY_URL` (the gateway's address, without `/v1`), then your
organization's address `<org url>/ai/<upstream>` when the destination is
`online`, then this machine's app lane (`observer apps lane add`) when it is
`local` or `both`. The upstream defaults to `openai` or `anthropic`; name
another with the first argument. With nothing to use the helpers raise
`GatewayNotConfigured`: they never fall back to the provider itself. On the
machine's app lane the client keeps the provider's own key
(`OPENAI_API_KEY`); a remote gateway never receives it.
`gateway_base_url("openai")` returns just the base URL for any other client.

The client sends your app's end user and service, a request id and the
current span's `traceparent`, and follows no redirect. A refusal reads as a
`GatewayRefusalError` (`sb.gateway_refusal(err)` on the model SDK's error, or
`parse_gateway_refusal(status, body, headers)`): `kind` is `budget_exceeded`
(402, with `budget`), `model_not_allowed`, `admission_denied`,
`plan_required` (403), `quota_exceeded` (429, with `retry_after`) or `other`,
and `plan_refusal` carries the plan detail when the plan is why.

## Sandboxes

Beta. Run code your app or its model wrote in a sandbox, not on your machine.
Sandboxes are off by default on the node: a person turns on the
`apps.sandbox` component and a sandbox backend. A person mints a token for
the app with `observer apps sandbox token mint <name>` (it is shown once) and
the app reads it from `SUPERBASED_APP_TOKEN`. The node must be this machine
(`127.0.0.1`, `::1` or `localhost`; `SUPERBASED_NODE_URL`, default
`http://127.0.0.1:8081`). A refusal raises `SandboxError` with a `code`, a
`status` and a `message`.

```python
from superbased_sdk import sandbox

with sandbox.create(network="none", ttl=600) as box:  # stopped when the block ends
    box.write_files([{"path": "main.py", "content": "print(6 * 7)"}])
    print(box.run(["python3", "main.py"], env={"GREETING": "hi"}).stdout)
    print(box.read_file("main.py").text())
print(sandbox.run_code("print(42)").stdout)
```

`box.run(cmd, stream=True)` gives the output events as they come (use it in a
`with` block, or call `close()` to end it early), and `box.extend(ttl=900)`
gives the box a longer life. `env` applies to that run only. `read_file`
answers the whole file and its `size`; a file over the asked maximum (default
and ceiling 4 MiB) is refused with `too_large`. A result's `exit_code` is -1
when no exit status was read. A create waits up to 6 minutes and a run its
wall-clock limit (600 s when none is given) plus 60 s; past that the error's
code is `timeout`.

## When the plan does not include AI Apps

The organization's AI Apps gateway refuses ingest when its plan does not
include AI Apps (HTTP 403 `plan_required`) or this month's allowance is used
up (HTTP 429). The SDK reads that answer as a typed error,
`sb.PlanRefusalError`: a `PlanRequiredError` for the first, an
`AllowanceExceededError` for the second. `message` says why, and
`upgrade_url` is where the organization's billing owner changes the plan. It
also has `code`, `status`, `capability`, `plan` (the plan in force),
`allowance`, `plans` (the plans that include more), and on a 429 `quota` and
`retry_after` (seconds).

- `get_prompt()`, `get_dataset()` and `run_experiment()` raise it. It is also
  the `PromptFetchError` or `ExperimentError` they raise, so an existing
  `except` still catches it.
- The calls that never raise carry it: `ScoreResult.plan_refusal`,
  `Verdict.plan_refusal` (from `admit()`) and `ExperimentResult.plan_refusal`.
  `get_trace_cost()` returns None, as for any failed read.
- Export never raises. A refused export shows in
  `sb.diagnostics()["plan_refusal"]` (a dict of the same fields;
  `plan_refusal_at` says when), and the SDK logs one warning line a minute
  with the message and the upgrade URL. The last refusal of any call is kept
  there.

```python
try:
    prompt = sb.get_prompt("support-reply")
except sb.PlanRefusalError as e:
    print(e.message, e.upgrade_url)
```

`sb.parse_plan_refusal(status, body, headers)` reads a refusal from any HTTP
answer, and returns None for anything else.

## When a model call is not recorded

The SDK records a model call only through the instrumentor that patched the
provider client the app calls. When that cannot happen it says so instead of
leaving a bare HTTP span: a provider client the app has installed (`openai`,
`anthropic`, `google.genai`) whose target ends up `skipped: not_installed`
(install the extra, `pip install "superbased-sdk[openai]"`), `skipped:
host_provider` (the app registered its own provider: call
`sb.instrument(["openai"])` after it) or `error: ...` is one WARNING on the
`superbased_sdk` logger at `init()` and a line in
`sb.diagnostics()["instrument_notes"]`. While the app runs, an HTTP client
span (httpx, requests, aiohttp instrumentation) to a model provider's API
host (`api.openai.com`, `api.anthropic.com`,
`generativelanguage.googleapis.com`, `bedrock-runtime.<region>.amazonaws.com`)
whose parent spans reach the root with no model span on the way is counted in
`sb.diagnostics()["uninstrumented_model_calls"]` and logged once per provider
with the fix (a parent the SDK cannot see, such as a remote one, is never
counted; a CHAIN span that carries a model name is no model span). The SDK
never records such a call itself or guesses its model or tokens; the AI Apps
trace view marks the span "not instrumented", unpriced. On the organization's AI Apps pages the mark comes from traces the organization's own gateway received (an app exporting to it); a trace a machine forwards through its obs push (`[org_client.share.obs]`) does not carry it, since the provider-call column is filled by the gateway feed only. The machine's own "Your AI apps" trace view shows it for those.

## An app that already uses OpenTelemetry

If the app registered an OpenTelemetry SDK `TracerProvider` before
`sb.init()`, the SDK adds its span processor to that provider instead of
replacing it, so the app's spans and the SDK's land in one trace. Sampling,
`should_export` and `mask` then apply only to what the SDK exports; your own
exporters see the original spans. Anything this SDK sends, a stock OTel
exporter pointed at superbased can send too; see
[`examples/raw_otlp.py`](examples/raw_otlp.py).

Never set the resource attribute `sbo.emitted_by=observer`: it marks
telemetry superbased emitted itself, and a resource carrying it is dropped at
ingestion.

## Changelog

### Unreleased

- **`localhost` on this machine is sent to `127.0.0.1`.** The machine copy's
  address and the dashboard address no longer wait on `::1` first, which
  cost about 2 seconds a connection on Windows and could lose a short
  script's spans and logs. A timed-out flush or shutdown now names
  `shutdown_timeout` and, when the organization's address names
  `localhost`, suggests `127.0.0.1`.
- **A folder named like a library is not the library.** A directory beside
  the app named `openai`, `anthropic` or `agents` (no `__init__.py`) no
  longer makes `init()` report that library as installed, warn that its
  calls are not recorded, or list it in `diagnostics()` as pending.
- **Span errors with content off.** With `capture_content=False`, exported
  spans no longer carry error text, an instrumentor's spans included. An
  `exception` event keeps `exception.type` and `exception.escaped` and loses
  `exception.message`. The stack trace of an error the SDK records itself
  goes without messages; one another library recorded is left out. An ERROR
  status's description becomes the exception's type (else `error.type`, else
  empty), and that includes a description your own code set. Attributes
  holding error text, such as `error.message`, are dropped. An experiment
  item's error is posted as its type alone; `result.items` keeps the
  message. If you read status descriptions from exported spans with content
  off, expect the type where the message was. With content on nothing
  changes.
- **Logs, exceptions and runtime metrics** (all off by default): `logs=`
  (`off`, `errors`, `trace`, `all`), `log_level`, `log_rate`,
  `log_body_max_chars`, `log_attributes`, `metrics="runtime"` and
  `metrics_interval`, each with its `SUPERBASED_*` variable. Your `logging`
  records go to the gateway's logs endpoint with the trace and span they were
  written in; uncaught exceptions are recorded before the previous hook runs.
  A 403 turns logs off for the process; the plan's logs cap pauses them
  ("Logs paused") until it resets. Traces are not affected by either.
- **The `apm` extra** (`pip install "superbased-sdk[apm]"`, Python 3.10 or
  later) adds runtime metrics. The core install gains no dependency.
- `diagnostics()` gains `collectors`, `logs`, `logs_source`, `log_floor`,
  `metrics`, `metrics_source`, `logs_exported`, `logs_dropped`,
  `logs_failed_exports`, `metrics_exports` and `metrics_failed_exports`.
- `flush()` and `shutdown()` also send queued log records and metrics, within
  the same `shutdown_timeout`.

### 0.2.0

- **`setup`**: one command from a project to its first trace
  (`uvx superbased-sdk setup`, `python -m superbased_sdk setup`): detection,
  the install, the online device sign-in or this computer's AI Apps enable,
  a hello span with its link, and the one init line.
- **`init()` instruments by itself** (`instrument=`, `SUPERBASED_INSTRUMENT`,
  default `auto`) when the SDK owns the tracer provider. If your app called
  `instrument([...])` and deliberately left an installed library out, it now
  gets spans for that library too: pass `instrument=[...]` to `init()` to
  keep the old set. If it wraps model calls with `llm_span` by hand, those
  calls now appear twice: pass `instrument="off"`. An app with its own
  OpenTelemetry provider is unchanged, and `openai-agents` is instrumented
  only when named.
- **The service name comes from the project** (`pyproject.toml`, else the
  folder). An app that relied on `custom-app` starts a new service in the
  dashboard: set `service_name=` or `SUPERBASED_SERVICE_NAME` to keep it.
- **The SDK-held key file** is read as the destination's third rung
  (`sdk_file`) and the third credential record.
- **The first-trace line** on a terminal.
- `diagnostics()` gains `instrument`, `instrumented`, `service_name`,
  `service_name_source`, `sdk_file` and `first_trace_link`; `mode` can read
  `standalone` (the SDK's own provider beside a non-SDK one the app
  registered).

## Development

```bash
cd sdk/python
pip install -e ".[test,dev]"                 # unit tests and mypy
pip install -e ".[test-instrument]"          # + the offline instrumentation scenarios (Python 3.10+)
pip install -e ".[test-instrument-crewai]"   # the CrewAI scenario, in its own environment (Python 3.10-3.13)
pytest
mypy
```

From the repository root, `go test ./tests/sdkcontract` checks the shared
fixtures in `sdk/contract/` (attribute keys, instrumentation spans) against
the Go vocabulary.
