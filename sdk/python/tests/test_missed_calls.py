"""Decision L-455: a model call the SDK did not instrument is loud, never
silent. The provider-host table, init()'s report for an installed but
uninstrumented provider client, and the call-seen watcher on the SDK's span
processor (an HTTP span to a provider's host with no model span above it)."""

import logging

import pytest

import superbased_sdk as sb
from superbased_sdk import _instrument as I
from superbased_sdk import _missedcalls as M


@pytest.mark.parametrize(
    "host,want",
    [
        ("api.openai.com", "openai"),
        ("API.OpenAI.com.", "openai"),
        ("api.openai.com:443", "openai"),
        ("api.anthropic.com", "anthropic"),
        ("generativelanguage.googleapis.com", "gcp.gemini"),
        ("bedrock-runtime.us-east-1.amazonaws.com", "aws.bedrock"),
        ("bedrock.us-east-1.amazonaws.com", None),
        ("api.openai.com.evil.example", None),
        ("", None),
    ],
)
def test_provider_host_table(host, want):
    r = M.provider_of_host(host)
    assert (r.provider if r else None) == want


@pytest.mark.parametrize(
    "name,attrs,want",
    [
        ("fetch POST https://api.openai.com/v1/responses", {}, "openai"),
        ("POST", {"url.full": "https://api.anthropic.com/v1/messages"}, "anthropic"),
        ("POST", {"http.url": "https://u:p@api.openai.com:443/v1/chat/completions?x=1"}, "openai"),
        ("POST", {"server.address": "bedrock-runtime.eu-west-1.amazonaws.com"}, "aws.bedrock"),
        ("POST", {"url.full": "https://proxy.local/v1", "server.address": "api.openai.com"}, "openai"),
        ("GET", {"url.full": "https://example.com/"}, None),
        ("chain step", {}, None),
    ],
)
def test_provider_of_call(name, attrs, want):
    r = M.provider_of_call(name, attrs)
    assert (r.provider if r else None) == want


def test_every_row_names_a_target():
    for r in M.PROVIDERS:
        assert r.target in I._BY_NAME, r.provider


def test_model_spans_are_recognised():
    assert M.is_model_span({"openinference.span.kind": "LLM"})
    assert M.is_model_span({"gen_ai.operation.name": "chat"})
    assert M.is_model_span({"gen_ai.request.model": "gpt-5-nano"})
    assert not M.is_model_span({"openinference.span.kind": "CHAIN"})
    assert not M.is_model_span({"http.url": "https://api.openai.com/v1/responses"})


def test_init_report_rule_table():
    installed = lambda mod: mod in ("openai", "anthropic", "google.genai", "boto3")  # noqa: E731
    warnings, notes = M.init_report(
        {
            "openai": I.SKIPPED_NOT_INSTALLED,
            "anthropic": I.SKIPPED_HOST_PROVIDER,
            "gemini": I.PENDING,
            "bedrock": I.SKIPPED_NOT_INSTALLED,  # boto3 says nothing about Bedrock: never warned at init
        },
        installed,
    )
    assert len(warnings) == 2, warnings
    assert warnings[0].startswith("openai is installed but its calls are not recorded as model calls")
    assert 'pip install "superbased-sdk[openai]"' in warnings[0]
    assert 'instrument(["anthropic"])' in warnings[1] and "opentelemetry-instrument" in warnings[1]
    assert notes == ["google.genai is not instrumented yet (pending); it is on its first import"]
    assert M.init_report({"openai": I.INSTRUMENTED, "anthropic": I.ALREADY}, lambda m: True) == ([], [])
    assert M.init_report({"openai": I.SKIPPED_NOT_INSTALLED}, lambda m: False) == ([], [])
    assert "instrumenting it failed" in M.init_report({"openai": "error: boom"}, lambda m: True)[0][0]


def test_call_fix_follows_the_status():
    openai = M.PROVIDERS[0]
    assert "import openai" in M.call_fix(openai, I.PENDING)
    assert "llm_span()" in M.call_fix(openai, I.INSTRUMENTED)
    assert 'init(instrument=["openai"])' in M.call_fix(openai, None)
    assert "without the openai client" in M.call_fix(openai, I.SKIPPED_NOT_INSTALLED, client_installed=False)


def test_a_bare_provider_http_span_is_counted_and_warned_once(mem, caplog):
    from opentelemetry import trace
    from opentelemetry.trace import SpanKind

    sb.init(exporter=mem)
    tracer = trace.get_tracer("httpx")
    with caplog.at_level(logging.WARNING, logger="superbased_sdk"):
        for _ in range(2):
            with tracer.start_as_current_span(
                "POST", kind=SpanKind.CLIENT, attributes={"url.full": "https://api.openai.com/v1/responses"}
            ):
                pass
        # An instrumented call: the HTTP span is a child of the model span.
        with tracer.start_as_current_span("ChatCompletion", attributes={"openinference.span.kind": "LLM"}):
            with tracer.start_as_current_span(
                "POST", kind=SpanKind.CLIENT, attributes={"url.full": "https://api.openai.com/v1/responses"}
            ):
                pass
        # A server span's URL is its own route.
        with tracer.start_as_current_span(
            "POST /v1/responses", kind=SpanKind.SERVER, attributes={"url.full": "https://api.openai.com/v1/responses"}
        ):
            pass
    d = sb.diagnostics()
    assert d["uninstrumented_model_calls"] == {"openai": 2}
    ours = [r for r in caplog.records if "api.openai.com" in r.getMessage()]
    assert len(ours) == 1 and ours[0].levelno == logging.WARNING
    assert "a call to api.openai.com was seen with no model span" in ours[0].getMessage()
    assert any(n.startswith("a call to api.openai.com was seen") for n in d["instrument_notes"])


def test_init_warns_once_for_an_installed_client_under_a_host_provider(mem, monkeypatch, caplog):
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider

    if not I.findable("openai"):
        pytest.skip("openai is not installed")
    trace.set_tracer_provider(TracerProvider())
    monkeypatch.setenv("SUPERBASED_INSTRUMENT", "auto")
    with caplog.at_level(logging.WARNING, logger="superbased_sdk"):
        sb.init(exporter=mem)
        sb.init(exporter=mem, user="again")
    d = sb.diagnostics()
    assert d["instrumented"]["openai"] == I.SKIPPED_HOST_PROVIDER
    lines = [r.getMessage() for r in caplog.records if "openai is installed" in r.getMessage()]
    assert len(lines) == 1, lines
    assert 'instrument(["openai"])' in lines[0]
    assert any(n.startswith("openai is installed") for n in d["instrument_notes"])


def test_a_pending_client_is_a_live_note(monkeypatch):
    # init() saw openai installed and pending; the note follows the status.
    status = {"openai": I.PENDING}
    monkeypatch.setattr(I, "report", lambda: dict(status))
    monkeypatch.setattr(I, "findable", lambda m: m == "openai")
    M.note_init(status)
    assert M.snapshot()["instrument_notes"] == ["openai is not instrumented yet (pending); it is on its first import"]
    status["openai"] = I.INSTRUMENTED
    assert M.snapshot()["instrument_notes"] == []


# --- the model-span table (one rule with the server: kind llm or embedding) ---


@pytest.mark.parametrize(
    "attrs,want",
    [
        ({"openinference.span.kind": "LLM"}, True),
        ({"openinference.span.kind": " embedding "}, True),
        # An explicit kind wins over a model attribute.
        ({"openinference.span.kind": "CHAIN", "llm.model_name": "gpt-5-nano"}, False),
        ({"openinference.span.kind": "TOOL", "gen_ai.request.model": "gpt-5-nano"}, False),
        # An unknown kind falls through to the model attribute.
        ({"openinference.span.kind": "SOMETHING", "gen_ai.request.model": "gpt-5-nano"}, True),
        ({"gen_ai.operation.name": "chat"}, True),
        ({"gen_ai.operation.name": "execute_tool", "gen_ai.request.model": "gpt-5-nano"}, False),
        ({"langfuse.observation.type": "generation"}, True),
        ({"langfuse.observation.type": "span", "model": "gpt-5-nano"}, True),
        ({"traceloop.span.kind": "workflow", "gen_ai.request.model": "gpt-5-nano"}, False),
        ({"llm.request.type": "chat"}, True),
        ({"llm.request.type": "rerank"}, False),
        ({"gen_ai.request.model": "gpt-5-nano"}, True),
        ({"embedding.model_name": "text-embedding-3-small"}, True),
        ({"http.url": "https://api.openai.com/v1/responses"}, False),
    ],
)
def test_model_span_table(attrs, want):
    assert M.is_model_span(attrs) is want


# --- the ancestor walk: only a walk that reaches a root counts a miss ---


class _Ctx:
    def __init__(self, span_id):
        self.span_id = span_id


class _Span:
    """A span as the processor sees it: id, parent id (0 for a root), attributes."""

    def __init__(self, sid, parent=0, attributes=None, name=""):
        self._ctx = _Ctx(sid)
        self.parent = _Ctx(parent) if parent else None
        self.attributes = attributes or {}
        self.name = name
        self.kind = None

    def get_span_context(self):
        return self._ctx


_FETCH = {"url.full": "https://api.openai.com/v1/responses"}
_LLM = {"openinference.span.kind": "LLM"}


def _walk(events):
    """Replay ('start'|'end', span) events; return the per-provider counts and warnings."""
    M._reset_for_tests()
    lines = []
    for what, s in events:
        if what == "start":
            M.watch_start(s)
        else:
            M.watch_end(s, warn=lines.append, installed=lambda _m: True)
    return M.snapshot()["uninstrumented_model_calls"], lines


def test_walk_root_counts_and_a_model_ancestor_covers():
    root, f = _Span(1), _Span(2, 1, _FETCH)
    assert _walk([("start", root), ("start", f), ("end", f), ("end", root)])[0] == {"openai": 1}
    # A CHAIN span that carries a model attribute is not a model span: still a miss.
    chain = _Span(1, 0, {"openinference.span.kind": "CHAIN", "llm.model_name": "gpt-5-nano"})
    assert _walk([("start", chain), ("start", f), ("end", f), ("end", chain)])[0] == {"openai": 1}
    # The model span is still live: covered.
    llm, under = _Span(1, 0, _LLM), _Span(2, 1, _FETCH)
    assert _walk([("start", llm), ("start", under), ("end", under), ("end", llm)])[0] == {}
    # The model span already ended (a streamed body read after the call returned): covered.
    root, llm, under = _Span(1), _Span(2, 1, _LLM), _Span(3, 2, _FETCH)
    calls, lines = _walk(
        [("start", root), ("start", llm), ("start", under), ("end", llm), ("end", under), ("end", root)]
    )
    assert calls == {} and lines == []


def test_walk_a_parent_it_cannot_see_is_never_a_miss():
    # The model parent was evicted from the live map (_MAX_LIVE spans started after it).
    events = [("start", _Span(1, 0, _LLM))]
    events += [("start", _Span(100 + i)) for i in range(M._MAX_LIVE)]
    under = _Span(2, 1, _FETCH)
    events += [("start", under), ("end", under)]
    assert _walk(events)[0] == {}
    # A non-model parent that already ended.
    p, under = _Span(1), _Span(2, 1, _FETCH)
    assert _walk([("start", p), ("start", under), ("end", p), ("end", under)])[0] == {}
    # A remote parent (started in another process).
    remote = _Span(2, 999, _FETCH)
    calls, lines = _walk([("start", remote), ("end", remote)])
    assert calls == {} and lines == []
