# Next.js + OpenAI Responses API (TypeScript)

A Next.js app (App Router, `next build` + `next start`) whose route handler
`app/api/chat/route.ts` calls the OpenAI Responses API, traced with
superbased. It is the shape of a real miss (decision L-455): a Next.js app
whose OpenAI calls showed only as Next's `fetch POST
https://api.openai.com/v1/responses` span, so the trace said "no model calls",
0 tokens and model "-". The three things that make the calls show as model
calls are all here:

- `instrumentation.ts` calls `init()` once when the server starts. The SDK
  owns the tracer provider, so its `auto` setting instruments `openai` at its
  first load.
- `next.config.mjs` lists `openai`, its OpenInference instrumentation and
  the SDK in `serverExternalPackages`, so Next loads them as Node modules
  instead of bundling copies the instrumentation never patches.
- The route hands the `openai` module to `instrument(["openai"], { modules })`
  as well: a no-op when the auto step got there first, the fix when the
  module is bundled anyway.

`.npmrc` sets `install-links=true` because this example installs the SDK
from the checkout (`file:../../../../sdk/typescript`): a symlinked package
outside `node_modules` is app source to Next, which bundles it whatever
`serverExternalPackages` says and ends up with two copies of the SDK. An app
that installs `@superbased/sdk` from npm needs nothing of the kind.

`chatbot.ts` is the driver: it builds the app, starts it on a free port,
sends two turns (each one trace with the end user `user-ada`, a session and
the tenant `acme`), asks the app to flush, writes `run.json` and stops the
server. It exits non-zero when the SDK saw a model call it could not record
(`diagnostics().uninstrumentedModelCalls`), so a regression to the silent
miss fails before `verify.sh` runs.

Every call uses `gpt-5-nano`: `max_output_tokens` and a minimal reasoning
effort, no temperature.

## Install

Node 22.18 or newer (the driver is plain `.ts`, run with Node's type
stripping):

```bash
npm install
```

## Run against this machine

```bash
export OPENAI_API_KEY=...            # read from the environment only
export SUPERBASED_DESTINATION=local
node chatbot.ts                      # builds, serves, sends two turns; writes run.json
./verify.sh                          # needs python3; reads the machine's API
```

## Run against your organization

```bash
export SUPERBASED_DESTINATION=online           # or both
export SUPERBASED_ORG_URL=https://otlp.example.com
export SUPERBASED_API_KEY=<key_id>.<secret>    # signal traces (+ sdk:read for verify)
node chatbot.ts
./verify.sh --target org
```

## Expected output

Two turn lines, a diagnostics line with `"openai":"instrumented"` and
`"uninstrumentedModelCalls":{}`, and `all checks passed` from `./verify.sh`:
two LLM spans with model `gpt-5-nano...`, tokens and a `cost_source` on each.

## What a miss looks like

Take `openai` out of `serverExternalPackages` and the `instrument()` call
out of the route, and the calls are recorded only as Next's fetch spans.
The SDK then logs `@superbased/sdk: a call to api.openai.com was seen with
no model span, so it is not recorded as a model call ...` with the fix,
counts the calls in `diagnostics().uninstrumentedModelCalls`, and the AI
Apps trace view marks each such span "OpenAI call · not instrumented"
(unpriced, with no model or tokens) instead of a plain chain span.
