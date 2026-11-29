"""W2-RUN: the run_headers, run_start, usage_limits, tool_guard and
token_count cases of sdk/contract/ai-gateway-cases.json (_doc_runs sections 5
to 9), and the run control calls against a stub gateway."""

import json
import os

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import superbased_sdk as sb
from superbased_sdk import _token_table

CASES = os.path.join(os.path.dirname(__file__), "..", "..", "contract", "ai-gateway-cases.json")


def _load():
    if not os.path.exists(CASES):
        return {}
    with open(CASES, encoding="utf-8") as f:
        return json.load(f)


_ALL = _load()


def _cases(section):
    return _ALL.get(section, [])


def test_the_contract_has_every_section():
    if not _ALL:
        pytest.skip("sdk/contract is not present (an sdist)")
    assert len(_cases("run_headers")) >= 10 and len(_cases("run_start")) >= 5
    assert len(_cases("usage_limits")) >= 8 and len(_cases("tool_guard")) >= 10
    assert len(_ALL["token_count"]["cases"]) >= 10


@pytest.mark.parametrize("case", _cases("run_headers"), ids=lambda c: c["name"])
def test_run_headers_case(case):
    want = case["want"]
    if "problem" in want:
        with pytest.raises(sb.RunProblemError) as exc:
            sb.run_headers(case["run_id"], case["parent_run_id"])
        assert exc.value.problem == want["problem"] and isinstance(exc.value, ValueError)
        return
    assert sb.run_headers(case["run_id"], case["parent_run_id"]) == want["headers"]


@pytest.mark.parametrize("case", _cases("run_start"), ids=lambda c: c["name"])
def test_run_start_case(case):
    want = case["want"]

    def build():
        limits = sb.UsageLimits(**case["limits"])
        return limits, sb.run_start_body(case["service"], case["run_id"], case["parent_run_id"], limits)

    if "problem" in want:
        with pytest.raises(sb.RunProblemError) as exc:
            build()
        assert exc.value.problem == want["problem"]
        return
    limits, body = build()
    assert body == want["body"]
    # The limiter builds the same body.
    lim = sb.UsageLimiter(limits, run_id=case["run_id"], parent_run_id=case["parent_run_id"])
    assert lim.start_body(case["service"]) == want["body"]


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.mark.parametrize("case", _cases("usage_limits"), ids=lambda c: c["name"])
def test_usage_limits_case(case):
    want = case["want"]
    clock = FakeClock()
    if "problem" in want:
        with pytest.raises(sb.RunProblemError) as exc:
            sb.UsageLimiter(sb.UsageLimits(**case["limits"]), clock=clock)
        assert exc.value.problem == want["problem"]
        return
    lim = sb.UsageLimiter(sb.UsageLimits(**case["limits"]), clock=clock)

    def outcome(fn, *a):
        try:
            fn(*a)
        except sb.UsageLimitExceeded as exc:
            return exc.limit
        return "ok"

    got = []
    for op in case["ops"]:
        kind = op["op"]
        if kind == "request":
            got.append(outcome(lim.check_request, op["estimated_tokens"]))
        elif kind == "record":
            lim.record(op["tokens"], op["usd"])
            got.append("ok")
        elif kind == "tool_call":
            got.append(outcome(lim.check_tool_call))
        elif kind == "advance":
            clock.now += op["seconds"]
            got.append("ok")
        else:
            raise AssertionError(f"unknown op {kind}")
    assert got == want["outcomes"]


def test_usage_limiter_headers_and_validation():
    lim = sb.UsageLimiter(sb.UsageLimits(iterations=3), run_id="child", parent_run_id="root")
    assert lim.headers() == {"X-SBO-Run-Id": "child", "X-SBO-Parent-Run-Id": "root"}
    assert sb.UsageLimiter().headers() == {}
    for bad in ({"iterations": True}, {"usd": float("inf")}, {"tokens": "5"}, {"tool_calls": 0}):
        with pytest.raises(sb.RunProblemError) as exc:
            sb.UsageLimits(**bad)
        assert exc.value.problem == "bad_limit", bad
    with pytest.raises(sb.RunProblemError) as exc:
        sb.UsageLimiter(parent_run_id="root")
    assert exc.value.problem == "bad_run_id"
    lim = sb.UsageLimiter(sb.UsageLimits(tokens=10))
    lim.check_request(4)
    lim.record(5, 0.01)
    lim.check_tool_call()
    assert lim.usage == (1, 1, 5, 0.01)


def _decision_dict(d):
    out = {"action": d.action}
    if d.action in ("block", "defer", "retry"):
        out["message"] = d.message
    if d.action == "substitute":
        out["result"] = d.result
    return out


@pytest.mark.parametrize("case", _cases("tool_guard"), ids=lambda c: c["name"])
def test_tool_guard_case(case):
    want = case["want"]
    if "problem" in want:
        with pytest.raises(sb.RunProblemError) as exc:
            sb.ToolGuard(case["rules"])
        assert exc.value.problem == want["problem"]
        return
    g = sb.ToolGuard(case["rules"])
    got = [_decision_dict(g.check(c["tool"], c["args"])) for c in case["calls"]]
    assert got == want["decisions"]


def test_tool_guard_json_equality_keeps_bools_apart():
    g = sb.ToolGuard([{"tool": "t", "args": {"n": 1}, "action": "block", "message": "m"}])
    assert g.check("t", {"n": True}).action == "allow"
    assert g.check("t", {"n": 1.0}).action == "block"


def test_tool_guard_run():
    g = sb.ToolGuard(
        [
            {"tool": "weather", "action": "substitute", "result": {"temp_c": 21}},
            {"tool": "rm", "action": "block", "message": "no deleting"},
            {"tool": "email", "action": "defer", "message": "confirm the send"},
            {"tool": "sql", "action": "retry", "message": "add a LIMIT"},
            {"tool": "*", "action": "allow"},
        ]
    )
    calls = []

    def fn():
        calls.append(1)
        return "ran"

    assert g.run("search", {}, fn) == "ran" and len(calls) == 1
    assert g.run("weather", {"city": "Lisbon"}, fn) == {"temp_c": 21} and len(calls) == 1
    with pytest.raises(sb.ToolBlocked) as exc:
        g.run("rm", None, fn)
    assert exc.value.message == "no deleting" and exc.value.tool == "rm"
    with pytest.raises(sb.ToolDeferred) as exc:
        g.run("email", None, fn)
    assert exc.value.message == "confirm the send"
    with pytest.raises(sb.ToolRetry) as exc:
        g.run("sql", None, fn)
    assert exc.value.message == "add a LIMIT"
    with pytest.raises(sb.ToolBlocked) as exc:
        g.run("sql", None, fn)
    assert exc.value.message == "retry limit reached" and isinstance(exc.value, sb.ToolGuardStop)
    assert len(calls) == 1


@pytest.mark.parametrize("case", _ALL.get("token_count", {}).get("cases", []), ids=lambda c: c["name"])
def test_token_count_case(case):
    text = case["text"]
    assert sb.count_tokens(text, "bytes4") == case["bytes4"]
    assert sb.count_tokens(text) == case["bytes4"]
    assert sb.count_tokens(text, "script") == case["script"]
    assert sb.count_tokens(text, "nonsense") == case["bytes4"]
    raw = text.encode("utf-8")
    assert sb.count_request_tokens(raw, "script") == case["script"]
    assert sb.count_request_tokens(raw, "bytes4") == case["bytes4"]


def test_token_table_matches_the_contract():
    tc = _ALL.get("token_count")
    if not tc:
        pytest.skip("sdk/contract is not present (an sdist)")
    assert [list(c) for c in _token_table.CLASSES] == [[c["name"], c["per_rune"]] for c in tc["classes"]], "regenerate _token_table.py"
    assert [list(r) for r in _token_table.RANGES] == tc["ranges"], "regenerate _token_table.py"


def test_token_count_invalid_utf8():
    # Each invalid byte counts 1: 3 bad bytes + "ab" (0.6) = 3.6 -> 4.
    assert sb.count_request_tokens(b"\xff\xfe\xedab", "script") == 4
    assert sb.count_tokens("\ud800", "script") == 1  # a lone surrogate counts 1


VIEW = {
    "run_id": "child-1",
    "parent_run_id": "run-1",
    "service": "checkout-api",
    "depth": 1,
    "caps": {"requests": 20, "usd": 0.5, "tokens": None, "wall_clock_seconds": 300},
    "used": {"requests": 2, "usd": 0.01, "tokens": 900},
    "held": {"usd": 0.002, "tokens": 120},
    "started_at": "2026-11-26T10:00:00Z",
    "deadline_at": "2026-11-26T10:05:00Z",
    "killed_at": None,
    "kill_reason": None,
    "state": "open",
}


def _online(stub):
    sb.init(exporter=InMemorySpanExporter(), destination="online", org_url=stub.url, api_key="ik_1.s", discover=False)


def test_run_control_calls(stub):
    stub.route("POST", "/v1/sdk/runs", body={"run": VIEW})
    stub.route("GET", "/v1/sdk/runs/child-1", body={"run": VIEW})
    stub.route("POST", "/v1/sdk/runs/child-1/kill", body={"killed": ["child-1", "grandchild-1"]})
    _online(stub)

    lim = sb.UsageLimiter(sb.UsageLimits(iterations=20, usd=0.5, tool_calls=9), run_id="child-1", parent_run_id="run-1")
    view = sb.start_run(lim.start_body("checkout-api"))
    assert isinstance(view, sb.RunView)
    assert (view.run_id, view.parent_run_id, view.service, view.depth, view.state) == ("child-1", "run-1", "checkout-api", 1, "open")
    assert view.caps == VIEW["caps"] and view.used == VIEW["used"] and view.held == VIEW["held"]
    assert (view.started_at, view.deadline_at, view.killed_at, view.kill_reason) == ("2026-11-26T10:00:00Z", "2026-11-26T10:05:00Z", None, None)
    req = stub.requests[-1]
    assert (req["method"], req["path"]) == ("POST", "/v1/sdk/runs")
    assert req["body"] == {"service": "checkout-api", "run_id": "child-1", "parent_run_id": "run-1", "caps": {"requests": 20, "usd": 0.5}}
    h = {k.lower(): v for k, v in req["headers"].items()}
    assert h["authorization"] == "Bearer ik_1.s" and h["x-sbo-sdk-api-version"] == "1"

    assert sb.get_run("checkout api", "child-1") == view
    req = stub.requests[-1]
    assert (req["method"], req["path"], req["raw"]) == ("GET", "/v1/sdk/runs/child-1?service=checkout+api", b"")

    assert sb.kill_run("checkout-api", "child-1", "runaway loop") == ["child-1", "grandchild-1"]
    req = stub.requests[-1]
    assert (req["method"], req["path"]) == ("POST", "/v1/sdk/runs/child-1/kill")
    assert req["body"] == {"service": "checkout-api", "reason": "runaway loop"}


def test_run_control_refusals_and_bad_arguments(stub):
    stub.route("GET", "/v1/sdk/runs/gone", status=404, body={"error": "run_not_found", "message": "no such run"})
    _online(stub)
    with pytest.raises(sb.RunControlError) as exc:
        sb.get_run("checkout-api", "gone")
    assert exc.value.status == 404 and exc.value.code == "run_not_found"
    before = len(stub.requests)
    for call, problem in (
        (lambda: sb.get_run("", "x"), "bad_service"),
        (lambda: sb.kill_run("svc", "a/b"), "bad_run_id"),
        (lambda: sb.start_run({"service": "svc", "run_id": "x", "parent_run_id": "x", "caps": {}}), "bad_run_id"),
    ):
        with pytest.raises(sb.RunProblemError) as perr:
            call()
        assert perr.value.problem == problem
    assert len(stub.requests) == before


def test_run_control_needs_the_organization(dead_url):
    sb.init(exporter=InMemorySpanExporter(), destination="local", node_url=dead_url, discover=False)
    with pytest.raises(sb.RunControlError) as exc:
        sb.get_run("svc", "run-1")
    assert exc.value.status == 0
