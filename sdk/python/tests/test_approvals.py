"""App approvals (lane W3-APPROVALS, gap row C3): sdk/contract/approval-cases.json
through admit()'s defer options and the approvals client. The defer fields
go to the organization's admit route only; the 202 defer answer is a
verdict; wait_for_approval never raises; a second consume is a verdict."""

import json
import os
import time

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import superbased_sdk as sb

CASES = os.path.join(os.path.dirname(__file__), "..", "..", "contract", "approval-cases.json")


@pytest.fixture(scope="module")
def C():
    if not os.path.exists(CASES):
        pytest.skip("sdk/contract is not present (an sdist)")
    with open(CASES, encoding="utf-8") as f:
        return json.load(f)


def _cases(section):
    """The named rows of a list section, for parametrize (empty in an sdist)."""
    if not os.path.exists(CASES):
        return []
    with open(CASES, encoding="utf-8") as f:
        return json.load(f)[section]


def _online(stub):
    sb.init(exporter=InMemorySpanExporter(), destination="online", org_url=stub.url, api_key="ik_1.secret", discover=False)


def _hdr(req, name):
    return {k.lower(): v for k, v in req["headers"].items()}.get(name.lower())


def _assert_verdict(v, expect, what):
    for k, want in expect.items():
        assert getattr(v, k) == want, f"{what}: {k}"


def _assert_approval(a, expect, what):
    got = {"id": a.id, "status": a.status, "expires_at": a.expires_at, "decided_at": a.decided_at, "retry_after_ms": a.retry_after_ms}
    assert got == expect, what


# --- admit: the defer options and the additive verdict fields ---------------------------


def test_defer_202_is_a_verdict_carrying_the_approval(stub, C):
    c = C["defer_202"]
    stub.route("POST", "/v1/sdk/admit", status=c["status"], body=c["body"], headers=c["headers"])
    v = sb.admit("please refund o-1", org_url=stub.url, api_key="ik_1.secret", **C["admit_request"]["options"])
    _assert_verdict(v, c["expect"], "defer_202")
    assert v.http_status == c["status"] and v.degraded == "" and v.verdict_id == c["body"]["verdict_id"]
    req = stub.requests[-1]
    assert req["path"] == "/v1/sdk/admit" and _hdr(req, "Authorization") == "Bearer ik_1.secret"
    for k, want in C["admit_request"]["body_fields"].items():
        assert req["body"][k] == want, k


def test_park_unavailable_answers_the_ask_as_without_defer(stub, C):
    c = C["park_unavailable"]
    stub.route("POST", "/v1/sdk/admit", status=c["status"], body=c["body"])
    v = sb.admit("please refund o-1", org_url=stub.url, api_key="ik_1.secret", **C["admit_request"]["options"])
    _assert_verdict(v, c["expect"], "park_unavailable")
    assert v.allowed is False


def test_verdict_fields_are_empty_when_absent(stub, C):
    stub.reply({"allowed": True, "decision": "allow", "mode": "enforce"})
    v = sb.admit("hi", org_url=stub.url, api_key="ik_1.secret")
    for row in C["verdict_fields"]:
        assert getattr(v, row["python"]) in ("", 0), row["python"]
        assert row["python"] in v.to_dict()
    stub.reply(b"nope", status=500)
    d = sb.admit("hi", org_url=stub.url, api_key="ik_1.secret")
    for row in C["verdict_fields"]:
        assert getattr(d, row["python"]) in ("", 0), "degraded " + row["python"]


def test_admit_request_omits_unset_fields(stub, C):
    stub.reply({"allowed": True, "decision": "allow", "mode": "enforce"})
    sb.admit("hi", org_url=stub.url, api_key="ik_1.secret")
    sb.admit("hi", org_url=stub.url, api_key="ik_1.secret", defer=False, tool="", run_id="")
    for req in stub.requests:
        for k in C["admit_request"]["omitted_when_unset"]:
            assert k not in req["body"], k
    sb.admit("hi", org_url=stub.url, api_key="ik_1.secret", tool="refund")
    assert [k for k in C["admit_request"]["omitted_when_unset"] if k in stub.requests[-1]["body"]] == ["tool"]


def test_defer_fields_never_go_to_a_machine(stub, monkeypatch, C):
    stub.reply({"allowed": True, "decision": "allow", "mode": "enforce"})
    opts = C["admit_request"]["options"]
    sb.admit("hi", endpoint=stub.url + "/api/obs/admission/check", **opts)
    monkeypatch.setenv("SUPERBASED_ADMISSION_ENDPOINT", stub.url + "/api/obs/admission/check")
    sb.admit("hi", **opts)
    monkeypatch.delenv("SUPERBASED_ADMISSION_ENDPOINT")
    sb.init(exporter=InMemorySpanExporter(), destination="local", node_url=stub.url, discover=False)
    sb.admit("hi", **opts)
    posts = [r for r in stub.requests if r["method"] == "POST"]
    assert len(posts) == 3
    for req in posts:
        assert req["body"]["text"] == "hi"
        for k in C["admit_request"]["never_sent_to_machine_route"]:
            assert k not in req["body"], (k, req["path"])


def test_org_mode_off_under_both_sends_the_machine_none(stub, stub2, C):
    stub.reply({"allowed": True, "decision": "allow", "mode": "off"})
    stub2.reply({"allowed": False, "decision": "deny", "mode": "enforce"})
    sb.init(exporter=InMemorySpanExporter(), destination="both", org_url=stub.url, api_key="ik_1.secret", node_url=stub2.url, discover=False)
    v = sb.admit("hi", **C["admit_request"]["options"])
    assert v.decision == "deny", "the machine decided"
    org = [r for r in stub.requests if r["path"] == "/v1/sdk/admit"]
    assert org, "the org was asked first"
    for k, want in C["admit_request"]["body_fields"].items():
        assert org[0]["body"][k] == want, k
    machine = [r for r in stub2.requests if r["method"] == "POST" and r["path"].endswith("/api/obs/admission/check")]
    assert machine, "the machine was asked"
    for k in C["admit_request"]["never_sent_to_machine_route"]:
        assert k not in machine[0]["body"], k
    assert _hdr(machine[0], "Authorization") is None


def test_explicit_endpoint_on_the_org_admit_path_gets_the_fields(stub, C):
    stub.reply({"allowed": True, "decision": "allow", "mode": "enforce"})
    sb.admit("hi", endpoint=stub.url + "/v1/sdk/admit", api_key="ik_1.secret", **C["admit_request"]["options"])
    for k, want in C["admit_request"]["body_fields"].items():
        assert stub.requests[-1]["body"][k] == want, k


# --- the approvals client ---------------------------------------------------------------


def test_request_approval_parks_on_the_org_with_the_key(stub, C):
    c = C["request_approval"]
    stub.route("POST", "/v1/sdk/approvals", status=c["status"], body=c["body"])
    _online(stub)
    a = sb.request_approval(**c["call"])
    _assert_approval(a, c["expect"], "request_approval")
    req = stub.requests[-1]
    assert req["path"] == "/v1/sdk/approvals"
    assert _hdr(req, "Authorization") == "Bearer ik_1.secret" and _hdr(req, "X-SBO-SDK-API-Version") == "1"
    assert req["body"] == c["call"], "the call, by its wire names, and nothing else"


def test_request_approval_defaults_the_service_to_admits(stub):
    _online(stub)
    stub.reply({"allowed": True, "decision": "allow", "mode": "enforce"})
    sb.admit("hi")
    service = stub.last("/v1/sdk/admit")["body"]["service"]
    assert service
    stub.reply({"id": "apr_3", "status": "pending"}, status=202)
    sb.request_approval("refund", trace_id="0af7651916cd43dd8448eb211c80319c")
    assert stub.last("/v1/sdk/approvals")["body"] == {"tool": "refund", "service": service, "trace_id": "0af7651916cd43dd8448eb211c80319c"}


def test_tool_and_id_are_checked_before_any_call(stub):
    _online(stub)
    for call in (lambda: sb.request_approval(""), lambda: sb.request_approval("  "), lambda: sb.get_approval(""), lambda: sb.consume_approval("", "x")):
        with pytest.raises(ValueError):
            call()
    assert stub.requests == []


def test_poll_every_approval_view(stub, C):
    _online(stub)
    for p in C["poll"]:
        stub.route("GET", "/v1/sdk/approvals/apr_1", status=p["status"], body=p["body"])
        _assert_approval(sb.get_approval("apr_1"), p["expect"], p["name"])
    assert _hdr(stub.requests[-1], "Authorization") == "Bearer ik_1.secret"


def _script_polls(stub, C, names):
    """Answer each GET of apr_1 with the next named poll row (the last repeats)."""
    polls = {p["name"]: p for p in C["poll"]}
    seen = []

    def answer(req):
        name = names[min(len(seen), len(names) - 1)]
        seen.append(name)
        if name == "not_found":
            return 404, {"error": "not_found", "message": "no such approval", "api_version": "v1"}, {}
        if name == "error":
            return 500, {"error": "internal", "message": "boom", "api_version": "v1"}, {}
        return polls[name]["status"], polls[name]["body"], {}

    stub.route("GET", "/v1/sdk/approvals/apr_1", answer)


def _recording_sleep(log):
    """A sleep that records what it was asked and waits only a few ms of it."""

    def nap(seconds):
        log.append(seconds)
        time.sleep(min(seconds, 0.005))

    return nap


@pytest.mark.parametrize("w", _cases("wait"), ids=lambda w: w["name"])
def test_wait(stub, C, w):
    _online(stub)
    _script_polls(stub, C, w["polls"])
    slept = []
    got = sb.wait_for_approval("apr_1", w["timeout_ms"] / 1000.0, sleep=_recording_sleep(slept))
    assert got == w["expect"]
    for s in slept:
        assert 0 < s <= min(5.0, w["timeout_ms"] / 1000.0)
    if w["timeout_ms"] >= 5000:
        assert all(s == 5.0 for s in slept), "retry_after_ms honoured"


def test_wait_honours_retry_after_and_never_raises(stub, C):
    _online(stub)
    answers = [
        (200, {"id": "apr_1", "status": "pending", "retry_after_ms": 1234}, {}),
        (200, {"id": "apr_1", "status": "pending"}, {}),
        (200, {"id": "apr_1", "status": "approved"}, {}),
    ]
    stub.route("GET", "/v1/sdk/approvals/apr_1", lambda req: answers.pop(0))
    slept = []
    assert sb.wait_for_approval("apr_1", 60, sleep=_recording_sleep(slept)) == "approved"
    assert slept == [1.234, 5.0]
    assert sb.wait_for_approval("", 0.01) == "error"
    pending = {p["name"]: p for p in C["poll"]}["pending"]
    stub.route("GET", "/v1/sdk/approvals/apr_1", status=200, body=pending["body"])

    def boom(_):
        raise RuntimeError("x")

    assert sb.wait_for_approval("apr_1", 60, sleep=boom) == "error"


@pytest.mark.parametrize("c", _cases("consume"), ids=lambda c: c["name"])
def test_consume(stub, C, c):
    _online(stub)
    stub.route("POST", "/v1/sdk/approvals/apr_1/consume", status=c["status"], body=c["body"], headers=c.get("headers"))
    call = dict(C["request_approval"]["call"])
    call.pop("reviewer")
    v = sb.consume_approval("apr_1", **call)
    _assert_verdict(v, c["expect"], c["name"])
    assert v.http_status == c["status"]
    req = stub.requests[-1]
    assert _hdr(req, "Authorization") == "Bearer ik_1.secret"
    assert req["body"] == {"tool": "refund", "args": {"order": "o-1", "amount": 10}, "service": "checkout", "run_id": "run-1"}


def test_consume_a_message_only_admit_approval_presents_the_text(stub):
    _online(stub)
    stub.reply({"allowed": True, "decision": "allow", "approval_id": "apr_1", "approval_status": "consumed"})
    v = sb.consume_approval("apr_1", text="please refund order o-1", service="checkout")
    assert v.allowed is True
    assert stub.requests[-1]["body"] == {"service": "checkout", "text": "please refund order o-1"}


def test_errors_raise_like_the_other_control_calls(stub):
    _online(stub)
    stub.reply({"error": "not_found", "message": "app approvals are off for this organization", "api_version": "v1"}, status=404)
    for call in (lambda: sb.request_approval("refund"), lambda: sb.get_approval("apr_x"), lambda: sb.consume_approval("apr_x", "refund")):
        with pytest.raises(sb.ApprovalError) as e:
            call()
        assert e.value.status == 404 and e.value.code == "not_found"
    stub.reply({"error": "bad_request", "message": "args has a duplicate member", "api_version": "v1"}, status=400)
    with pytest.raises(sb.ApprovalError) as e:
        sb.request_approval("refund")
    assert e.value.status == 400 and e.value.code == "bad_request"
    stub.reply({"error": "conflict", "message": "x"}, status=409)
    with pytest.raises(sb.ApprovalError) as e:
        sb.consume_approval("apr_1", "refund")
    assert e.value.status == 409
    stub.reply(b"not json", status=200)
    with pytest.raises(sb.ApprovalError) as e:
        sb.get_approval("apr_1")
    assert e.value.code == "bad_response"


def test_the_key_rides_only_to_the_org(stub):
    sb.init(exporter=InMemorySpanExporter(), destination="local", node_url=stub.url, api_key="ik_1.secret", discover=False)
    for call in (lambda: sb.request_approval("refund"), lambda: sb.get_approval("apr_1"), lambda: sb.consume_approval("apr_1", "refund")):
        with pytest.raises(sb.ApprovalError) as e:
            call()
        assert e.value.code == "no_target"
    assert sb.wait_for_approval("apr_1", 0.01) == "error"
    assert stub.requests == []
