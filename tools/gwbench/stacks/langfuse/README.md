# langfuse: not run in W1

**Product:** Langfuse AI Gateway 4.86.0 (Rust, `/usr/local/bin/ai-gateway`),
`langfuse/ai-gateway@sha256:efaa15e27b97be5d539ea6dd36515a0df28f1afe8a59d868a300187ec524914e`,
MIT (OCI label `org.opencontainers.image.licenses`), source revision
`cb335bf30a599d88364c5a9910b1e0bd26de3482` per the image label.

**Why it was not run.** The gateway is not a standalone proxy. At start it
connects to a Langfuse web server (`LANGFUSE_AI_GATEWAY_WEB_URL`, with a
`LANGFUSE_AI_GATEWAY_SERVICE_KEY`) and takes its keys, providers and routes
from it; it also needs Redis (`LANGFUSE_AI_GATEWAY_REDIS_URL`). A probe in the
W1 session (gateway pointed at the mock as its "web", Redis local) started and
logged `gateway connected to web`, then answered `404` (route `unmatched`) for
`/v1/chat/completions`, because no project, key or provider existed. A fair
run needs the full self-hosted Langfuse stack as its control plane (web,
worker, PostgreSQL, ClickHouse, Redis, S3-compatible storage), provisioned
with a project, an API key and an OpenAI-compatible provider pointed at the
mock. Emulating Langfuse's control plane in the mock would not be a fair
system under test, so it was not done.

**Environment variables the binary reads** (from the binary's strings):
`LANGFUSE_AI_GATEWAY_WEB_URL`, `LANGFUSE_AI_GATEWAY_ALLOW_HTTP_WEB_URL`,
`LANGFUSE_AI_GATEWAY_SERVICE_KEY`, `LANGFUSE_AI_GATEWAY_REDIS_URL`,
`LANGFUSE_AI_GATEWAY_REDIS_AUTH`, `LANGFUSE_AI_GATEWAY_REDIS_CLUSTER_ENABLED`,
`LANGFUSE_AI_GATEWAY_MAX_REQUEST_BYTES`,
`LANGFUSE_AI_GATEWAY_REQUEST_MEMORY_OVERHEAD_BYTES`,
`LANGFUSE_AI_GATEWAY_MAX_EXECUTION_SECONDS`,
`LANGFUSE_AI_GATEWAY_CONNECTION_DRAIN_TIMEOUT_SECONDS`,
`LANGFUSE_AI_GATEWAY_SHUTDOWN_TIMEOUT_SECONDS`,
`LANGFUSE_AI_GATEWAY_TELEMETRY_BATCH_LINGER_MS`,
`LANGFUSE_AI_GATEWAY_TELEMETRY_SHUTDOWN_TIMEOUT_SECONDS`. Its boot line
reports `memory_budget_bytes=1073741824`, `max_request_bytes=16777216`,
`max_execution_seconds=600`, `stall_timeout_seconds=120`.

**To finish it (a later wave):** add the Langfuse web + worker + PostgreSQL +
ClickHouse + Redis + MinIO compose (pinned digests), provision a project and
an OpenAI-compatible provider through Langfuse's public API, then write
`up.sh` / `config-dump.sh` / `down.sh` in the shape of the other stacks. The
benchmark plan's Langfuse claims (C19, C20) are at 2 vCPU, so its cells run at
`GWB_SUT_CPUS=2`, which is the standard shape here.

`compose.yaml` holds the gateway service only, so the pin is recorded; it is
not runnable on its own.
