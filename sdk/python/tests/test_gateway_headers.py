"""Review E-64 (ruling D29): the Python SDK sends the AI gateway's app
identity headers, at parity with the TypeScript SDK's gatewayFetch()."""

import asyncio

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import superbased_sdk as sb


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("SUPERBASED_DISCOVER", "0")
    sb.init(destination="local", service_name="support-bot", user="init-user", exporter=InMemorySpanExporter())


def test_headers_name_the_request_user_and_the_service(app):
    h = sb.gateway_headers()
    assert h["X-Superbased-User"] == "init-user"
    # No lane URL: no service header (the org gateway reads the key's binding
    # and refuses another name; r2-app review S5).
    assert "X-Superbased-Service" not in h
    assert "X-Superbased-Service" not in sb.gateway_headers("https://org.example/ai/openai/v1/chat/completions")
    assert sb.gateway_headers("http://127.0.0.1:8820/up/cove/v1/chat/completions")["X-Superbased-Service"] == "support-bot"
    assert h["X-SBO-Request-Id"].startswith("sdk-")
    with sb.propagate_attributes(user="alice"):
        assert sb.gateway_headers()["X-Superbased-User"] == "alice"


def test_values_the_clients_cannot_send_are_left_out(app):
    for bad in ("", "zoë", "a\nb"):
        with sb.propagate_attributes(user=bad):
            got = sb.gateway_headers().get("X-Superbased-User")
            assert got in (None, "init-user"), (bad, got)
    from superbased_sdk._gatewayid import _app_value

    assert _app_value("x" * 513) == "" and _app_value("x" * 512) == "x" * 512


class FakeRequest:
    def __init__(self, headers, url=None):
        self.headers = headers
        if url is not None:
            self.url = url


@pytest.mark.parametrize(
    "url,want",
    [
        ("http://127.0.0.1:8820/up/cove/v1", True),
        ("http://localhost:8820/up/cove", True),
        ("http://[::1]:8820/up/x/v1/chat/completions", True),
        ("http://127.0.0.1:8820/v1", False),
        ("https://org.example/ai/openai/v1", False),
        ("https://org.example/up/cove/v1", False),
        ("not a url", False),
    ],
)
def test_only_the_machine_app_lane_takes_the_service_header(url, want):
    """v1.49.0 lane app: the org gateway takes the service from the key's
    binding, so the service header goes only to the machine's /up/<lane>."""
    assert sb.sends_service_header(url) is want


def test_the_hooks_send_the_service_only_to_the_machine_app_lane(app):
    org = FakeRequest({}, "https://org.example/ai/openai/v1/chat/completions")
    sb.gateway_event_hooks()["request"][0](org)
    assert "X-Superbased-Service" not in org.headers and org.headers["X-Superbased-User"] == "init-user"
    lane = FakeRequest({}, "http://127.0.0.1:8820/up/cove/v1/chat/completions")
    sb.gateway_event_hooks()["request"][0](lane)
    assert lane.headers["X-Superbased-Service"] == "support-bot"


def test_the_hooks_keep_a_header_the_request_already_has(app):
    req = FakeRequest({"x-superbased-user": "explicit", "X-SBO-Request-Id": "mine"})
    sb.gateway_event_hooks()["request"][0](req)
    assert req.headers["x-superbased-user"] == "explicit" and req.headers["X-SBO-Request-Id"] == "mine"
    assert "X-Superbased-User" not in req.headers and "X-Superbased-Service" not in req.headers  # no URL: not the lane
    req2 = FakeRequest({})
    asyncio.run(sb.async_gateway_event_hooks()["request"][0](req2))
    assert req2.headers["X-Superbased-User"] == "init-user"


def test_requests_auth_wraps_the_sessions_auth(app):
    seen = []

    def inner(r):
        seen.append(True)
        r.headers["Authorization"] = "Bearer k"
        return r

    req = sb.GatewayAuth(inner)(FakeRequest({}, "http://127.0.0.1:8820/up/cove/v1/chat/completions"))
    assert seen and req.headers["Authorization"] == "Bearer k" and req.headers["X-Superbased-Service"] == "support-bot"
    org = sb.GatewayAuth(inner)(FakeRequest({}, "https://org.example/ai/openai/v1/chat/completions"))
    assert org.headers["Authorization"] == "Bearer k" and "X-Superbased-Service" not in org.headers


def test_httpx_client_sends_the_headers(app, stub):
    httpx = pytest.importorskip("httpx")
    stub.reply({})
    with sb.propagate_attributes(user="alice"):
        with httpx.Client(event_hooks=sb.gateway_event_hooks()) as c:
            c.post(stub.url + "/v1/chat/completions", json={})
    h = {k.lower(): v for k, v in stub.requests[-1]["headers"].items()}
    # the stub is not the machine's /up/<lane>: the key's binding names the service
    assert h["x-superbased-user"] == "alice" and "x-superbased-service" not in h


def test_requests_session_sends_the_headers(app, stub):
    requests = pytest.importorskip("requests")
    stub.reply({})
    s = requests.Session()
    s.auth = sb.GatewayAuth(s.auth)
    with sb.propagate_attributes(user="bob"):
        s.post(stub.url + "/v1/chat/completions", json={})
    h = {k.lower(): v for k, v in stub.requests[-1]["headers"].items()}
    assert h["x-superbased-user"] == "bob" and "x-superbased-service" not in h
