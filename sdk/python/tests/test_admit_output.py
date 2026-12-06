"""admit_output(): the org's output check. Request shape, verdict fields,
redact, observe, mode off, failure mapping and fail_closed, no org URL."""

import pytest

import superbased_sdk as sb

ALLOW = {"allowed": True, "decision": "allow", "severity": "info", "mode": "enforce", "direction": "output", "api_version": "v1"}


def test_path_constant():
    assert sb.SDK_ADMIT_OUTPUT_PATH == "/v1/sdk/admit/output"


def test_posts_answer_and_identifiers(stub):
    stub.reply(ALLOW)
    v = sb.admit_output("the answer", org_url=stub.url + "/", api_key="sbk_test", model="gpt-5", requested_model="fast",
                        tenant="t", user="u", session="s", request_id="r", trace_id="a" * 32)
    assert v.allowed is True and v.decision == "allow" and v.degraded == "" and v.http_status == 200
    req = stub.requests[0]
    assert req["path"] == "/v1/sdk/admit/output"
    assert req["headers"].get("Authorization") == "Bearer sbk_test"
    assert req["body"] == {"text": "the answer", "tenant": "t", "user": "u", "session": "s", "service": "custom-app",
                           "trace_id": "a" * 32, "request_id": "r", "model": "gpt-5", "requested_model": "fast"}


def test_dry_run_only_when_set(stub):
    stub.reply(ALLOW)
    sb.admit_output("x", org_url=stub.url)
    assert "dry_run" not in stub.requests[0]["body"]
    sb.admit_output("x", org_url=stub.url, dry_run=True)
    assert stub.requests[1]["body"]["dry_run"] is True


def test_redact_carries_rewritten_answer(stub):
    stub.reply({"allowed": True, "decision": "redact", "severity": "high", "criterion": "c.pii", "mode": "enforce",
                "redacted_text": "mail [REDACTED]", "flags": ["c.tone", 3], "latency_ms": 7, "verdict_id": "admo_1",
                "policy_version": "4"})
    v = sb.admit_output("mail a@b.c", org_url=stub.url)
    assert v.decision == "redact" and v.redacted_text == "mail [REDACTED]"
    assert v.flags == ["c.tone"] and v.verdict_id == "admo_1" and v.policy_version == "4" and v.latency_ms == 7


def test_deny_withholds_observe_releases(stub):
    stub.reply({"allowed": False, "decision": "deny", "criterion": "c.secrets", "mode": "enforce"})
    v = sb.admit_output("key sk-123", org_url=stub.url)
    assert v.allowed is False and v.criterion == "c.secrets"
    stub.reply({"allowed": True, "decision": "deny", "criterion": "c.secrets", "mode": "observe"})
    v = sb.admit_output("key sk-123", org_url=stub.url)
    assert v.allowed is True and v.mode == "observe"


def test_mode_off_released(stub):
    stub.reply({"allowed": True, "decision": "allow", "mode": "off"})
    v = sb.admit_output("x", org_url=stub.url)
    assert v.allowed is True and v.mode == "off" and v.degraded == ""


@pytest.mark.parametrize("closed", [False, True])
@pytest.mark.parametrize(
    "body,status,cause",
    [(b"nope", 404, sb.UNAVAILABLE), (b"nope", 503, sb.HTTP_ERROR), (b"not json", 200, sb.BAD_RESPONSE),
     (b'{"decision":"allow"}', 200, sb.BAD_RESPONSE)],
)
def test_failures_degrade(stub, closed, body, status, cause):
    stub.reply(body, status=status)
    v = sb.admit_output("x", org_url=stub.url, fail_closed=closed)
    assert v.degraded == cause and v.http_status == status and v.allowed is (not closed)


def test_transport_and_timeout(stub):
    v = sb.admit_output("x", endpoint="http://127.0.0.1:9/v1/sdk/admit/output")
    assert v.degraded == sb.TRANSPORT and v.allowed is True
    stub.reply(ALLOW)
    stub.delay = 0.5
    v = sb.admit_output("x", org_url=stub.url, timeout=0.05)
    assert v.degraded == sb.TIMEOUT


def test_env_fail_closed(stub, monkeypatch):
    monkeypatch.setenv("SUPERBASED_OUTPUT_FAIL_CLOSED", "1")
    stub.reply(b"down", status=503)
    assert sb.admit_output("x", org_url=stub.url).allowed is False


def test_no_org_calls_nothing(stub):
    v = sb.admit_output("x")
    assert v.degraded == "route_not_configured" and v.allowed is True
    assert stub.requests == []


def test_env_org_and_key(stub, monkeypatch):
    stub.reply(ALLOW)
    monkeypatch.setenv("SUPERBASED_ORG_URL", stub.url)
    monkeypatch.setenv("SUPERBASED_API_KEY", "sbk_env")
    sb.admit_output("x")
    assert stub.requests[0]["path"] == "/v1/sdk/admit/output"
    assert stub.requests[0]["headers"].get("Authorization") == "Bearer sbk_env"


# fix-output item 5: an answer the org refused to check as too large (413) is
# withheld by default even with fail_closed false; release_too_large (or
# $SUPERBASED_OUTPUT_RELEASE_TOO_LARGE) releases it. Before, a 413 was a
# client-http-error and the unchecked answer was released.
def test_413_withholds_unless_release_too_large(stub, monkeypatch):
    stub.reply(b'{"error":"too_large"}', status=413)
    v = sb.admit_output("x", org_url=stub.url)
    assert v.degraded == sb.OUTPUT_TOO_LARGE and v.http_status == 413
    assert v.allowed is False and v.decision == "deny"
    v = sb.admit_output("x", org_url=stub.url, release_too_large=True)
    assert v.degraded == sb.OUTPUT_TOO_LARGE and v.allowed is True
    monkeypatch.setenv("SUPERBASED_OUTPUT_RELEASE_TOO_LARGE", "1")
    v = sb.admit_output("x", org_url=stub.url)
    assert v.allowed is True


# fix-output item 5: a redacted answer larger than the admit body cap (1 MiB)
# is read whole. Before, the body was cut at 1 MiB, failed to parse, and the
# bad response released the original answer.
def test_large_redacted_answer_is_read_whole(stub):
    redacted = "é" * (400 << 10)  # 400 Ki characters, about 2.4 MiB as \u escapes
    stub.reply({"allowed": True, "decision": "redact", "mode": "enforce", "redacted_text": redacted})
    v = sb.admit_output("x", org_url=stub.url, timeout=10)
    assert v.degraded == "" and v.decision == "redact" and v.redacted_text == redacted


# RV2-OUT-2: the server answers an over-cap body with an early 413 and closes
# the connection, which the client saw as a reset (transport) and released.
# admit_output measures the UTF-8 encoded body first: over the cap it makes
# no call and withholds the answer. "é" is one character but 2 UTF-8 bytes, so
# this answer is under the cap by len() and over it on the wire.
def test_answer_over_cap_in_utf8_bytes_is_withheld_without_a_call(stub):
    assert sb.OUTPUT_CHECK_MAX_BODY_BYTES == 512 * 1024
    stub.reply(ALLOW)
    answer = "é" * (300 << 10)
    assert len(answer) < sb.OUTPUT_CHECK_MAX_BODY_BYTES
    v = sb.admit_output(answer, org_url=stub.url)
    assert stub.requests == []
    assert v.degraded == sb.OUTPUT_TOO_LARGE and v.http_status == 0
    assert v.allowed is False and v.decision == "deny" and v.reason == "answer too large to check"
    assert "bytes; the output check accepts at most 524288" in v.error


# RV2-OUT-2: the body is UTF-8 JSON, like the TypeScript SDK's, so the same
# answer fits the cap in both. With ensure_ascii every "é" took 6 bytes and a
# 100 Ki-character answer (200 KiB of UTF-8) would have been too large.
def test_non_ascii_answer_under_the_cap_is_sent_as_utf8(stub):
    stub.reply(ALLOW)
    answer = "é" * (100 << 10)
    v = sb.admit_output(answer, org_url=stub.url, timeout=10)
    assert v.degraded == "" and v.allowed is True
    assert stub.requests[0]["body"]["text"] == answer
    # A lone surrogate cannot be UTF-8: the escaped form is sent instead.
    v = sb.admit_output("a\ud800b", org_url=stub.url)
    assert v.degraded == "" and len(stub.requests) == 2


def test_release_too_large_never_overrides_fail_closed(stub, monkeypatch):
    stub.reply(ALLOW)
    answer = "a" * (600 << 10)
    v = sb.admit_output(answer, org_url=stub.url, release_too_large=True)
    assert v.degraded == sb.OUTPUT_TOO_LARGE and v.allowed is True
    v = sb.admit_output(answer, org_url=stub.url, release_too_large=True, fail_closed=True)
    assert v.allowed is False and v.reason == "answer too large to check"
    monkeypatch.setenv("SUPERBASED_OUTPUT_FAIL_CLOSED", "1")
    monkeypatch.setenv("SUPERBASED_OUTPUT_RELEASE_TOO_LARGE", "1")
    v = sb.admit_output(answer, org_url=stub.url)
    assert v.allowed is False
    # The same on a server's 413.
    stub.reply(b'{"error":"too_large"}', status=413)
    v = sb.admit_output("x", org_url=stub.url)
    assert v.http_status == 413 and v.allowed is False
    assert len(stub.requests) == 1
