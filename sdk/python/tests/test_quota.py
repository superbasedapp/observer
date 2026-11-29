"""The customer governance API client (AI gateway wave 2, lane W2-BUDSCOPE):
get_quota() and get_usage_ledger() read the org's /v1/sdk routes with the SDK
key, refuse a missing or doubled subject, and surface the org's off switch."""

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import superbased_sdk as sb

QUOTA = {
    "api_version": "v1",
    "subject": {"level": "customer", "id": "cust-9"},
    "windows": [{"window": "monthly", "window_value": "2026-11", "limits": [{"unit": "usd", "cap": 10, "committed": 3.25, "remaining": 6.75}]}],
}


def _online(stub):
    sb.init(exporter=InMemorySpanExporter(), destination="online", org_url=stub.url, api_key="ik_1.secret", discover=False)


def test_get_quota_reads_the_org_with_the_key(stub):
    stub.route("GET", "/v1/sdk/quota", body=QUOTA)
    _online(stub)
    q = sb.get_quota(customer="cust-9")
    assert q["windows"][0]["limits"][0]["remaining"] == 6.75
    req = stub.requests[-1]
    assert req["path"] == "/v1/sdk/quota?customer=cust-9"
    h = {k.lower(): v for k, v in req["headers"].items()}
    assert h["authorization"] == "Bearer ik_1.secret" and h["x-sbo-sdk-api-version"] == "1"
    sb.get_quota(end_user="alice")
    assert stub.requests[-1]["path"] == "/v1/sdk/quota?end_user=alice"


def test_subject_must_be_exactly_one(stub):
    _online(stub)
    for kwargs in ({}, {"customer": "a", "end_user": "b"}, {"customer": "  "}):
        with pytest.raises(ValueError):
            sb.get_quota(**kwargs)
    assert stub.requests == []


def test_off_switch_and_errors(stub):
    _online(stub)
    stub.route("GET", "/v1/sdk/quota", body={"error": "customer_api_disabled", "message": "off"}, status=404)
    with pytest.raises(sb.CustomerAPIDisabledError):
        sb.get_quota(customer="c")
    stub.route("GET", "/v1/sdk/quota", body={"error": "internal"}, status=500)
    with pytest.raises(sb.QuotaError):
        sb.get_quota(customer="c")


def test_usage_ledger_pages(stub):
    def answer(req):
        if req["path"].endswith("cursor=n1"):
            return 200, {"entries": [{"request_id": "r1"}], "next_cursor": ""}, {}
        return 200, {"entries": [{"request_id": "r2", "requests": 1}], "next_cursor": "n1"}, {}

    stub.route("GET", "/v1/sdk/usage-ledger", answer)
    _online(stub)
    page = sb.get_usage_ledger(customer="c", limit=1)
    assert page["entries"][0]["request_id"] == "r2" and page["next_cursor"] == "n1"
    assert stub.requests[-1]["path"] == "/v1/sdk/usage-ledger?customer=c&limit=1"
    page = sb.get_usage_ledger(customer="c", limit=1, cursor=page["next_cursor"])
    assert page["next_cursor"] == ""
    with pytest.raises(ValueError):
        sb.get_usage_ledger(customer="c", limit=501)


def test_needs_the_online_destination(stub):
    sb.init(exporter=InMemorySpanExporter(), destination="local", node_url=stub.url, discover=False)
    with pytest.raises(sb.QuotaError):
        sb.get_quota(customer="c")
    assert stub.requests == []
