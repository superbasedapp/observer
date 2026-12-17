#!/usr/bin/env python3
"""Dry-run canary for one Python example: no provider call, ever.

Runs in the example's own virtualenv, with the same superbased settings the
real chatbot would get (destination, machine and org addresses), and checks
the parts that do not need a model:

  * the SDK starts and resolves the expected destination;
  * ``sb.instrument(<the example's targets>)`` answers ``instrumented`` for
    every target (the framework and its instrumentor are installed);
  * one synthetic trace (a root AGENT span and one manual LLM span with fixed
    usage) is exported, so verify.py can prove ingest, identity, tokens and
    cost on the machine and/or the org exactly as for a live run.

Writes a run record in the chatbot's run.json shape. Exit 0 when the SDK set
up cleanly; verify.py decides the rest. Provider keys are stripped from the
environment by the runner before this starts.

With ``--logs-metrics`` (the logs-and-metrics scenario, e2e.py
run_logs_metrics) the trace also carries an INFO log written in the agent
span and an exception logged in the LLM span, and the run record names the
logger, both span ids and the SDK's collector counters. The runner turns the
collectors on through the environment (SUPERBASED_LOGS=trace,
SUPERBASED_METRICS=runtime), as an app would without changing code.

  python canary.py --targets openai --service e2e-canary --model gpt-5-nano \
      --provider openai --out run.json
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time

INPUT, OUTPUT, CACHED = 1000, 100, 0

# The logs-and-metrics scenario's records (e2e.py LOGS_METRICS_* reads them back).
SCENARIO_LOGGER = "planea_e2e.orders"
SCENARIO_ORDER = "o-42"


def lookup_order(order_id: str) -> None:
    """Raises: the exception the scenario logs (its top frame is this function)."""
    raise LookupError(f"order {order_id} not found")


def _span_id() -> str:
    from opentelemetry import trace

    ctx = trace.get_current_span().get_span_context()
    return format(ctx.span_id, "016x") if ctx.is_valid else ""


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--targets", default="", help="comma list passed to sb.instrument()")
    p.add_argument("--service", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--provider", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--admit-probe", default="", help="also call sb.admit(<text>) and record the verdict")
    p.add_argument("--logs-metrics", action="store_true", help="also log in the trace and record the collectors")
    a = p.parse_args()

    # The examples on Claude turn the Anthropic SDK's own spans off; the
    # canary makes no Anthropic call, but keep the same environment.
    os.environ.setdefault("ANTHROPIC_OPEN_TELEMETRY", "false")
    os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
    os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")

    if a.logs_metrics:
        # The app's own logging setup, before init(): the root logger passes
        # WARNING and above unless the app lowers it.
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    log = logging.getLogger(SCENARIO_LOGGER)

    import superbased_sdk as sb

    run_id = os.environ.get("RUN_ID", str(int(time.time())))
    sb.init(service_name=a.service, release="planea-e2e-canary")
    targets = [t for t in a.targets.split(",") if t]
    status = sb.instrument(targets) if targets else {}
    status = {k: str(v) for k, v in (status or {}).items()}
    print("instrument:", status, file=sys.stderr)

    user, session, tenant = "user-ada", f"canary-{run_id}", "acme"
    trace_ids = []
    span_ids = {}
    with sb.propagate_attributes(user=user, session_id=session, tenant=tenant):
        with sb.span("canary-turn", kind=sb.AGENT):
            trace_ids.append(sb.get_current_trace_id())
            if a.logs_metrics:
                span_ids["agent"] = _span_id()
                log.info("looking up order %s", SCENARIO_ORDER)
            with sb.llm_span("canary-chat", model=a.model, provider=a.provider) as s:
                if a.logs_metrics:
                    span_ids["llm"] = _span_id()
                    try:
                        lookup_order(SCENARIO_ORDER)
                    except LookupError:
                        log.exception("order lookup failed")
                sb.set_usage(s, input_tokens=INPUT, output_tokens=OUTPUT, cache_read_tokens=CACHED,
                             response_model=a.model, response="canary")
    verdicts = []
    if a.admit_probe:
        v = sb.admit(a.admit_probe)
        # criterion, verdict_id, http_status and error say who decided: an
        # online check must carry the org's own verdict (finding AE-2).
        verdicts.append({"probe": a.admit_probe, "decision": v.decision, "allowed": v.allowed, "mode": v.mode,
                         "degraded": v.degraded, "criterion": v.criterion, "verdict_id": v.verdict_id,
                         "http_status": v.http_status, "error": v.error})
    sb.flush()  # with --logs-metrics also the log records and one metrics export
    diag = sb.diagnostics()
    keys = ["destination", "destination_source", "destinations", "signed_in", "credential_source", "failed_exports",
            "dropped_spans", "warnings"]
    if a.logs_metrics:
        keys += ["collectors", "logs", "logs_source", "log_floor", "metrics", "metrics_source", "logs_exported",
                 "logs_dropped", "logs_failed_exports", "metrics_exports", "metrics_failed_exports"]
    record = {
        "service": a.service, "run_id": run_id, "user": user, "session": session, "tenant": tenant,
        "trace_ids": trace_ids, "calls": [{"kind": "canary", "input": INPUT, "output": OUTPUT, "cached": CACHED}],
        "instrument": status, "verdicts": verdicts,
        "diagnostics": {k: diag.get(k) for k in keys},
    }
    if a.logs_metrics:
        record["logs_metrics"] = {"logger": SCENARIO_LOGGER, "span_ids": span_ids, "exception_type": "LookupError",
                                  "top_function": lookup_order.__name__}
    with open(a.out, "w") as f:
        json.dump(record, f, indent=2, default=str)
    sb.shutdown()
    bad = {k: v for k, v in status.items() if v not in ("instrumented", "already")}
    if bad:
        print(f"canary: not instrumented: {bad}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
