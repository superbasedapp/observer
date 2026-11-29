# T17 / D3 task success: run-later design

Status: designed, not run. Plan decision D-22 is not taken, so no model is
called. The operator names the model, the provider account and the budget
when D-22 is taken. Until then `gwbench toolsearch offline` publishes the
schema-token half only, labelled "first to publish on our own suite (not a
beat)".

## What it measures

Benchmark plan T17: "≥ 93% fewer [schema tokens] at ≥ 508 tools, with the
same pass rate on the same suite; cost per success beside it". Cell D3: tokens,
success and wall time at 10, 100 and 500 tools.

The offline half counts schema tokens per turn. This half answers the
question the offline number cannot: does a model given only `search_tools`
and `call_tool` (search mode) or `search_tools` and `execute_code` (code
mode) still complete the same tasks as a model given the whole catalogue
(full mode), and what does each success cost?

## Setup

- **Tools.** A mock MCP server serves the committed synthetic catalogue
  (`testdata/catalog508.json`, sha256 recorded in every result). Each tool
  answers a deterministic canned result derived from its name and a hash of
  its arguments (no real backend, no network beyond loopback). The result
  carries a per-task marker the final answer must repeat.
- **Gateway.** The mock server is registered as one member of a dev
  observer-mcpgw virtual server, run three times with `discovery_mode`
  `direct` (full), `meta_tool` (search) and `code` (code). Code mode needs a
  Linux host with bwrap and a Python interpreter (`[agent_access.code_mode]
  enabled = true`, `runtime_python` set); the run records the code-mode caps.
  The catalogue a model sees at size N is the first N tools of the fixture
  (the same slice the offline numbers use).
- **Agent loop.** One fixed loop for every cell: the same system prompt, the
  same model, temperature 0 where the provider supports it, at most 8 turns
  per task, the provider's prompt caching left at its default and recorded.
  The loop is a plain MCP client in gwbench (no framework), so the only
  difference between cells is the catalogue mode and size.

## The task suite

Tasks are generated from the fixture by a seeded generator (committed
beside the fixture, like it), at each size from that size's tools only, so a
task at 10 tools never names a tool outside the first 10.

| Family | Per size | Expected sequence | What it tests |
|---|---|---|---|
| Single lookup | 20 | 1 call (`<d>_get_<n>` with a given id) | Finding one tool by intent |
| Two-step chain | 15 | `<d>_list_<n>s` then `<d>_update_<n>` on a returned id | Search, then act on a result |
| Three-step | 10 | list, then get, then a write (`archive`, `assign`, `tag`) | Several searches in one task |
| Near-duplicate | 10 | the tool in the domain the instruction names, never its twin in another domain (`tickets_archive_ticket` vs `support_archive_ticket`) | Ranking and disambiguation |
| No tool | 5 | no member call | False calls |

60 tasks per size; at 10 tools a family with no eligible tool is skipped and
the count is recorded. Each task is run 3 times per cell (n = 180 per mode
and size, fewer at 10 tools), interleaved across modes so drift in the
provider affects every mode alike.

Instructions are natural language written from templates ("Archive the
ticket the support team opened most recently") and never contain the tool
name, so a full-mode model cannot match it by string.

## Scoring

A task **passes (strict)** when:

1. the member calls the agent made are exactly the expected sequence, in
   order (`search_tools` calls are free in search and code modes; a code
   mode execution's nested calls count as member calls);
2. every expected call's arguments validate against the tool's input schema
   and match the task's checked values (the id from the earlier result, the
   named domain's values);
3. the final answer repeats the marker of the last expected result.

**Lenient** pass: 2 and 3 hold and the expected calls appear in order, with
extra member calls allowed. Both are reported; strict is the headline.

A refused call (the policy front's deny, or `approval_required_in_code_mode`)
fails the task; the suite's grants allow every tool, so a refusal is a
defect to report, never a scoring choice.

## Statistics and cost

- **Pass rate** per (mode, size): passes / n with the Wilson 95% interval,
  `stats.Wilson(passes, n, stats.Z95)` (`tools/gwbench/stats`). At p = 0.9
  and n = 180 the half-width is about 4.4 points.
- **"Same pass rate"** (T17): the search (or code) mode's strict Wilson
  interval overlaps full mode's at the same size and the point difference is
  at most 2 points. Otherwise the difference is reported as it is.
- **Tokens:** metered input, cached input and output tokens per task, from
  the provider's own usage fields (not the bytes/4 estimate), beside the
  offline estimate for the same cell.
- **Cost per task:** metered tokens priced with the provider's published
  rate card on the run date (rates recorded in the result).
- **Cost per success:** total cost of a cell / its strict passes, with a
  range from the Wilson bounds (total cost / (n × Hi) to total cost /
  (n × Lo)). Reported beside the token reduction, as T17 asks.
- **Wall time:** per task, first request to final answer; p50 and p95 with
  `stats` histograms; code mode's execution time (sandbox startup included)
  reported separately from model time.
- **Turns per task** and search calls per task, per cell.

## Budget

Full mode at 508 tools costs about 152,000 schema tokens per turn
(offline estimate). At about 3 turns per task, 60 tasks and 3 repeats that is
about 82 million input tokens for that one cell before caching, so the
operator's budget decides whether full mode at 500/508 runs all repeats,
fewer repeats, or with provider prompt caching on (recorded either way).
The harness refuses to start a run whose estimated input tokens exceed the
cap it is given (the `--max-samples` precedent of `gwbench guard efficacy`),
and stops a run that reaches its spend cap.

## Comparability and wording

- Our suite only. Bifrost's code mode figure (92.8% fewer input tokens at
  508 tools, 100% pass) comes from its own suite, which is not ours; every
  number here is labelled "first to publish on our own suite (not a beat)"
  and never "better than" any vendor.
- Each result records: the fixture sha256 and generator seed, the task
  generator's seed, the model id and version, the provider, the date, the
  gwbench and gateway commits, each virtual server's effective catalogue
  mode, the code-mode caps and runtime, and the rate card used.

## Decisions to take before the run (D-22)

- The model (one, named with its version) and the provider account.
- The budget cap and whether full mode at 500/508 runs all repeats.
- The run host for code mode (Linux with bwrap and the Python interpreter).
