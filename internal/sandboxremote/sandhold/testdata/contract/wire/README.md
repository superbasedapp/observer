# SandHold Wire contract (v1)

SandHold Wire is one typed, ordered, replayable, signed event stream per sandbox, aggregated per org (T22; design in sandhold_server `docs/design/sandbox-visibility-and-comms-design.md`). This directory is what every reader of the stream (the portal, the `sandhold` CLI, Observer, the ops console, webhook receivers, a customer's own verifier) tests against.

| File | What it is |
|---|---|
| `envelope.schema.json` | JSON Schema of one event: `v`, `id` (ULID), `org`, `sandbox`, `space`, `seq` (per sandbox, gap-free), `at` (host clock, ms), `type`, `observer`, `intent`, `actor`, `data`, `redactions`, `prev`, `kid`, `hash`, `sig`, and the node's `cursor`. |
| `types.json` | The v1 event types: family, who may observe each (`host:*` cannot be forged from inside the sandbox; `sandbox:*` are claims), the data fields and how a member reads it (`words`). |
| `events.schema.json` | JSON Schema of each type's data, generated from `types.json` by `control/internal/wire` (`TestEventsSchemaFromCatalog`; `UPDATE_CONTRACT=1`). |
| `redact.json` | The redaction rules (C11), versioned: applied to every string of an event's data before it is stored. Rules may be added; none is removed or weakened. |
| `redact-vectors.json` | Inputs and the exact redacted outputs; the Go redactor (`control/internal/wire`) and the Python reference (`conformance/wire/redact_ref.py`) both pass every vector. |
| `vectors/chain.json` | A run of events signed by a fixed test key, with the canonical bytes of each; `control/internal/wire` writes it (`UPDATE_CONTRACT=1`) and `conformance/wire/verify_ref.py` verifies it independently. |
| `vectors/wire-list.json` | `GET /v1/wire` and `GET /v1/sandboxes/{id}/wire` JSON answers (org cursor order, a type filter newest first, one sandbox in seq order after `after`, one intent) exactly as the node's handlers give them over a fixed run signed by the test key; `control/internal/api` writes it (`UPDATE_CONTRACT=1`). |
| `vectors/wire-stream.json` | The same stream as server-sent events (`Accept: text/event-stream`, `Last-Event-ID: 1`): the exact bytes of the replay, the `: live` mark and the first live event; written by `control/internal/api`. |

## Canonical bytes, hash and signature

An event's canonical bytes are its JSON without `hash`, `sig`, `cursor` and `erased`, with object keys sorted at every level, no insignificant whitespace, UTF-8 (non-ASCII not escaped, HTML characters not escaped). In Python: `json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`. To make that hold in every language the collector normalizes data before it signs: numbers are integers or have at most two decimals (an integral number is written as an integer), and strings carry no control characters except tab and newline and no U+2028 or U+2029.

- `hash` is `sha256:` and the hex SHA-256 of the canonical bytes.
- `prev` is the `hash` of the sandbox's event before it (absent on `seq` 1, or the anchor after retention).
- `sig` is `ed25519:` and the base64 signature of the canonical bytes by the node's key; `kid` is the first 16 hex digits of the SHA-256 of that public key (`GET /v1/wire/key`).

A reader checks that `seq` has no gap, that each `prev` is the hash before it, and that each event verifies; the run report carries the head hash (W7), so dropping or editing any event is detectable.

## Copies

Byte-identical copies live in Observer (`internal/sandboxremote/sandhold/testdata/contract/wire/`) and sandhold_server (`internal/opsui/testdata/contract/wire/`). Copy them in the same piece of work that changes a file here.
