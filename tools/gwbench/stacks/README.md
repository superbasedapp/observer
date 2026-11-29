# gwbench stacks

Every system under test, defined as compose files pinned by image digest, plus
the scripts that start, provision, describe and stop it. The harness itself
(`tools/gwbench`) talks to each stack over HTTP only; these scripts are the
stack's own setup, and they may use the product's own admin API or CLI.

Numbers from a shared cloud session are relative signals only and are never
published (benchmark plan section 6).

## Conventions (every stack)

- **Host networking.** Every container runs with `network_mode: host`, so no
  system under test pays a docker-proxy NAT hop that another does not.
- **CPU pinning.** Every system-under-test container (gateway, its database,
  its cache) gets the same cpuset and quota: `GWB_SUT_CPUSET` (default `2,3`)
  and `GWB_SUT_CPUS` (default `2`). The load driver and the mock run on the
  other cores (`taskset -c 0,1`). Run a competitor at its own published shape
  by changing both (Kong's 1 vCPU: `GWB_SUT_CPUS=1 GWB_SUT_CPUSET=3`).
- **One mock.** Every stack points at the same `gwbench mock` on
  `GWB_MOCK_URL` (default `http://127.0.0.1:18080`), as an OpenAI-compatible
  provider. No stack holds a real provider key; the placeholder
  `gwbench-mock-placeholder` stands in where a product insists on one.
- **State outside the repo.** `GWB_STATE` (default `/tmp/gwbench-state`)
  holds generated configs, logs and the throwaway keys each `up.sh` mints
  (`keys.env`, mode 600). Nothing under `stacks/` holds a secret.
- **Scripts.** `up.sh PROFILE` starts and provisions a stack and writes the
  gwbench `-target` spec to `$GWB_STATE/<stack>.target` (keys are named by
  environment variable, never inlined). `config-dump.sh` prints the
  *effective* runtime configuration from the running process or its admin
  API (benchmark plan rule 4), with keys redacted. `down.sh` stops it and
  removes its state.
- **Ports.** mock 18080; superbased gateway 18840 (second handler 18841),
  admin 18443, PostgreSQL 55432; LiteLLM 18400 (PostgreSQL 55433, Redis
  16380); Bifrost 18090; Portkey 18787; Kong 18000 (admin 18001); Tyk 18070
  (Redis 16381).

## Profiles

Benchmark plan rule 5 keeps three paths apart and never merges them.

| Profile | Definition | Who has it here |
|---|---|---|
| `bare` | Auth plus forward. Nothing else on the request path: no budget, no request log, no tracing, no content check. Where a product's OSS edition has no auth of its own, its bare profile is forward-only and labelled "no auth". | LiteLLM, Bifrost (no auth), Portkey (no auth), Kong, Tyk |
| `nocap` | **Ours, and not bare.** A virtual key with no caps, admission off, no egress markers, no stored model policy (the default allows every model), the gateway's concurrency limits raised above any offered load. It needs no product flag. Every request still inserts and settles a durable reservation row and writes an audit row, so it is labelled **"no-cap governed"**, never "bare". Our true bare path is W2-LEASE's uncapped fast path; T1 is decided after it lands. | superbased |
| `governed` | Key, multi-scope budget reservation, audit, tracing: three intersecting caps set far above the run's spend, so the cost measured is reserving and settling against three scopes, not refusing. | superbased (org monthly + member monthly + member daily token caps; strict reservation; PostgreSQL fsync and synchronous_commit on), LiteLLM (written, see below), Bifrost (written, see below) |
| `guarded` | Governed plus content checks. | not in W1 (W2-GUARD-WIRE). The streaming leak test runs against our egress-marker scan as it stands at the base. |

A competitor's `bare` number is compared with our `nocap` only as a
relative signal: ours carries a durable reservation theirs does not.

## Systems under test at the pin

Licences were read at the pinned image (OCI label, the package's own
metadata, or the vendor's published licence where the image carries none).
Benchmark publication clauses (rule 12, decision D-B3) have **not** been
checked; that is required before any number leaves the repository.

| Stack | Product and version | Image (digest) | Licence at the pin | Profiles here | Notes |
|---|---|---|---|---|---|
| `superbased` | observer-org from this repository (the commit is in `$GWB_STATE/sbbin/build.json`); `serve --role api` + `serve --role aigateway` | `debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` (binary bind-mounted), `postgres:16@sha256:07abc3f43c9395b0bdbbab36bc25ddb0e8d83cd4fcafb5fb7d6abe14ff156dd8` (16.16) | Apache-2.0 (ours); PostgreSQL Licence | nocap, governed; `two-handlers` adds a second gateway process on the same databases | Split topology: control and data in separate databases on one PostgreSQL 16, which `--role aigateway` requires. See "Shapes not run" for the standalone binary and the pooled role |
| `litellm` | LiteLLM proxy v1.111.0 (`LITELLM_RELEASE_TAG`) | `litellm/litellm@sha256:ce00096d012719d58c52cecfa373f7c6256dd1b0ff08f6fa607e10e9628f1f46` (the Docker Hub mirror; ghcr.io is not reachable from the session) | MIT (`License-Expression: MIT` in the litellm 1.111.0 metadata). The image also ships `litellm_enterprise` 0.1.86, under LiteLLM's enterprise licence, inactive without a licence key | bare (2 uvicorn workers, master key, no DB, no Redis, no callbacks), bare-rust (`LITELLM_RUST_FIRST=true`: the Rust front forwards every request to Python), governed (PostgreSQL + Redis, key/user/team `max_budget`) | `LITELLM_LOCAL_MODEL_COST_MAP=True` (no fetch at boot) |
| `bifrost` | Bifrost v2.6.0 (`/api/version`) | `maximhq/bifrost@sha256:5968d007ba4f74ee01bc4ceb071decb9927a0b7bb43dbb9072208f75e2d522e3` | Apache-2.0 (vendor; the image carries no licence label) | bare (no auth: the OSS auth middleware needs the config store; request logging and the logs store off), governed (config store, governance, a virtual key with a budget, `x-bf-vk` required) | Bifrost refuses to start without its vendor pricing datasheet and model parameters; both URLs point at the mock's `/_gwbench/empty.json`. Its default SQLite request log is turned off and stated. GOMAXPROCS follows the CPU quota (2) |
| `portkey` | `@portkey-ai/gateway` 1.15.2 | `portkeyai/gateway@sha256:97f094d9c8a764cbfaa2a7138c0017b247ca923bb06db1b4c13b7f8a33b5200d` | MIT (`package.json`) | bare (no auth: the OSS gateway forwards the caller's provider key) | Provider and mock address travel in Portkey's own request headers |
| `kong` | Kong Gateway OSS 3.9.5 | `kong@sha256:e9b87ddd0e6087792586e2cbba5ce91eadcbdd3d3673249aa4606f7207408c0d` | Apache-2.0 (vendor; the image's OCI label names its Ubuntu base) | bare (key-auth + ai-proxy, DB-less, access log off, workers = CPU quota) | Governed AI plugins are enterprise (D-23). ai-proxy buffering is Kong's default and is shown by `config-dump.sh` |
| `tyk` | Tyk Gateway OSS 5.8.20 | `tykio/tyk-gateway@sha256:bd7a677963e4c26ad65c53337785099a6d09014d1ec3760f91b42665fad59a97`, `redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe` (7.4.12) | MPL-2.0 (vendor; the image label says NOASSERTION). Redis 7.4 is RSALv2/SSPLv1 | bare (token auth + plain reverse proxy; rate limit, quota and analytics off) | Budget enforcement is enterprise (D-23). Tyk OSS has no OpenAI-aware plugin; its bare cell forwards bytes |
| `langfuse` | Langfuse AI Gateway 4.86.0 | `langfuse/ai-gateway@sha256:efaa15e27b97be5d539ea6dd36515a0df28f1afe8a59d868a300187ec524914e` | MIT (OCI label) | **not run** | See `langfuse/README.md` |

## Shapes not run (and why)

- **`cmd/observer-aigateway` (the standalone binary), on SQLite or
  PostgreSQL.** At the base commit it cannot open any database: its only
  database input is `[server].DBPath`, a field tagged `toml:"-"` (a Go-test
  shim), so every start ends with `orgserver/db.Open: DSN or Path is
  required`. SQLite is also refused for any long-running gateway by
  `orgserver/db`'s rule table (`PurposeAIGateway`, `sqliteRefused`). The
  single-org gateway is measured instead as `observer-org serve --role
  aigateway`, the same `gwhttp.Handler` wiring
  (`startSingleOrgAIGateway`), on PostgreSQL. The handback carries the
  request for the owner of `cmd/observer-aigateway/main.go`.
- **The pooled `--role aigateway` with a local `postgres:16`.** It serves an
  organization only when its `org.aigateway` component is on, its plan
  carries the capability and the platform's inference control is on, and it
  resolves the organization from the Host through the tenant router. Seeding
  a pooled platform, an entitlement and tenant routing from outside is a
  separate piece of setup; it was not done in W1.

## How to run

```bash
go build -o /tmp/gwbench ./tools/gwbench
taskset -c 0,1 /tmp/gwbench mock -listen 127.0.0.1:18080 &
SB_REPO=$PWD tools/gwbench/stacks/superbased/build.sh
GWBENCH=/tmp/gwbench tools/gwbench/stacks/dryrun.sh          # every stack: up, probe, one request, dump, down
GWBENCH=/tmp/gwbench tools/gwbench/stacks/h2h.sh /tmp/h2h    # the interleaved A1 head-to-head
/tmp/gwbench report -in /tmp/h2h/load -out /tmp/h2h/report -notes notes.json
```

A single stack by hand:

```bash
tools/gwbench/stacks/superbased/up.sh nocap
source /tmp/gwbench-state/keys.env
taskset -c 0,1 /tmp/gwbench load -cell A1 -prompt 1k -rates 100 \
  -target "name=direct,url=http://127.0.0.1:18080/v1/chat/completions,model=gpt-4o-mini" \
  -target "$(cat /tmp/gwbench-state/superbased.target)"
tools/gwbench/stacks/superbased/config-dump.sh
tools/gwbench/stacks/superbased/down.sh
```
