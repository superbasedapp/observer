// Command gwbench is a black-box benchmark harness for AI gateways (ours and
// competitors'), built from docs/plans/ai-gateway-competitive/
// benchmark-plan-2026-11-26.md section 5.
//
// It talks to every gateway over HTTP only and imports no package under this
// module's internal/ tree (TestGwbenchImportsNoInternalPackage), so it can
// ship in the public repository. Subcommands:
//
//	gwbench mock       a deterministic upstream (OpenAI chat, Responses, Anthropic)
//	gwbench load       the open-loop load driver with per-request timelines
//	gwbench budget     budget overshoot: N concurrent calls at X% of a cap
//	gwbench chaos      fault injection (a TCP fault proxy) and fail-open/closed
//	gwbench guard      guardrail latency and the streaming hold-back leak test
//	gwbench report     joins repeats into results.json and summary.md
//	gwbench fixture    prints or verifies the prompt fixture
//	gwbench autoroute  auto virtual model: overhead (D4), TTFT through auto (D5), the T16/D2 harness
//	gwbench toolsearch T17/D3: MCP schema tokens per turn in full, search and code catalogue modes
//	gwbench realtime   realtime WebSocket cell E1 (TTFA, jitter, barge-in) against its own mock
//
// Numbers from a shared cloud session are relative signals only and are never
// published (benchmark plan section 6). Stack definitions for every system
// under test live in stacks/.
package main
