"""sdk/contract/span-content-cases.json: what leaves on an error span with
capture_content off (SDKLOG-5). The TypeScript, Java and Go SDKs run the same
file; tests/sdkcontract pins it to the server."""

import json
import os

import pytest
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

import superbased_sdk as sb
from superbased_sdk import _keys as K
from superbased_sdk import _pipeline

CASES = os.path.join(os.path.dirname(__file__), "..", "..", "contract", "span-content-cases.json")
LANG = "python"
EXC_TYPE, EXC_MESSAGE, EXC_STACK = "exception.type", "exception.message", "exception.stacktrace"


def _load():
    if not os.path.exists(CASES):
        pytest.skip("sdk/contract is not present (an sdist)")
    with open(CASES, encoding="utf-8") as f:
        return json.load(f)


def _ids(section):
    if not os.path.exists(CASES):
        return []
    with open(CASES, encoding="utf-8") as f:
        data = json.load(f)
    return [c["name"] for c in data["cases"]["list"]] if section == "cases" else [c["key"] for c in data["error_text_keys"]["cases"]]


def test_word_lists_are_the_contracts():
    w = _load()["error_text_keys"]
    assert [[x["word"], x["suffix"]] for x in w["free_text_words"]] == [list(x) for x in K.FREE_TEXT_WORDS]
    assert list(K.STACK_WORDS) == w["stack_words"]
    assert list(K.ERROR_WORD_PREFIXES) == w["error_word_prefixes"]
    assert list(K.ERROR_WORDS) == w["error_words"]


@pytest.mark.parametrize("key", _ids("keys"))
def test_error_text_key(key):
    case = next(c for c in _load()["error_text_keys"]["cases"] if c["key"] == key)
    assert K.is_error_text_key(key) is case["drop"]


class _Raised(Exception):
    pass


def _error(case, frame_line):
    """The case's error, raised so it has a traceback; its cause raised too."""
    message = case.get("message", "").replace("{frame_line}", frame_line)
    try:
        if case.get("cause"):
            try:
                raise KeyError(case["cause"])
            except KeyError as inner:
                raise ValueError(message) from inner
        raise ValueError(message)
    except ValueError as exc:
        return exc


def _status_text(case, exc):
    text = case.get("status_text", "")
    if exc is not None:
        text = text.replace("{type}", type(exc).__name__).replace("{message}", str(exc))
    return text


def _run(case, data, mem):
    kw = {"exporter": mem, "capture_content": case["capture_content"]}
    if case.get("mask"):
        kw["mask"] = lambda value, key: "MASKED"
    sb.init(**kw)
    exc = _error(case, data["frame_lines"][LANG]) if case["source"] != "app_status" else None

    def decorate(sp):
        if case.get("error_type"):
            sp.set_attribute(K.ERROR_TYPE, case["error_type"])
        for k, v in (case.get("attributes") or {}).items():
            sp.set_attribute(k, v)
        if case.get("event"):
            sp.add_event(case["event"]["name"], case["event"]["attributes"])

    if case["source"] == "sdk":
        with pytest.raises(ValueError):
            with sb.span("case") as sp:
                decorate(sp)
                raise exc
    elif case["source"] == "instrumentation":
        tracer = trace.get_tracer("contract.instrumentation")
        with tracer.start_as_current_span("case", record_exception=False, set_status_on_exception=False) as sp:
            decorate(sp)
            sp.record_exception(exc)
            sp.set_status(Status(StatusCode.ERROR, _status_text(case, exc)))
    else:
        with sb.span("case") as sp:
            decorate(sp)
            sp.set_status(Status(StatusCode.ERROR, _status_text(case, None)))
    assert sb.flush(5)
    got = [s for s in mem.get_finished_spans() if s.name == "case"]
    assert len(got) == 1
    return got[0], exc


def _texts(span):
    out = [span.name, span.status.description or ""]
    for k, v in (span.attributes or {}).items():
        out += [k, str(v)]
    for ev in span.events:
        out.append(ev.name)
        for k, v in (ev.attributes or {}).items():
            out += [k, str(v)]
    return out


@pytest.mark.parametrize("name", _ids("cases"))
def test_span_case(name, mem):
    data = _load()
    case = next(c for c in data["cases"]["list"] if c["name"] == name)
    want = case["want"]
    span, exc = _run(case, data, mem)
    attrs = dict(span.attributes or {})
    exc_events = [e for e in span.events if e.name == "exception"]
    if want.get("absent_text"):
        leaks = [t for t in _texts(span) if want["absent_text"] in t]
        assert not leaks, leaks
    status = want["status"]
    assert span.status.status_code == StatusCode.ERROR
    if status == "exception_type":
        assert exc_events and span.status.description == exc_events[0].attributes[EXC_TYPE]
    elif status == "error_type":
        assert span.status.description == case["error_type"]
    elif status == "absent":
        assert not span.status.description
    elif status == "as_set":
        text = _status_text(case, exc) if case["source"] != "sdk" else f"{type(exc).__name__}: {exc}"
        assert span.status.description == text
    if want.get("exception_event"):
        assert exc_events
        for e in exc_events:
            assert e.attributes.get(EXC_TYPE)
            assert EXC_MESSAGE not in e.attributes
            if EXC_STACK in e.attributes:
                # own_only: only the SDK's own stack, built without messages.
                assert case["source"] == "sdk"
    for k in want.get("dropped", []):
        assert k not in attrs, k
    for k in want.get("kept", []):
        sent = (case.get("attributes") or {}).get(k, case.get("error_type") if k == K.ERROR_TYPE else None)
        assert attrs.get(k) == sent, k
    if case.get("event"):
        ev = next(e for e in span.events if e.name == case["event"]["name"])
        for k in want.get("event_dropped", []):
            assert k not in ev.attributes, k
        for k in want.get("event_kept", []):
            assert ev.attributes.get(k) == case["event"]["attributes"][k], k
    if want.get("untouched"):
        assert exc_events
        e = exc_events[0].attributes
        assert e[EXC_MESSAGE] == str(exc)
        assert str(exc) in e[EXC_STACK]


def test_sdk_error_keeps_its_own_stack_without_messages(mem):
    """The SDK's own event keeps a stack: types and frames, no message, the
    cause's type included (stack own_only)."""
    data = _load()
    case = next(c for c in data["cases"]["list"] if c["name"] == "content off: an SDK-marked error with a chained cause")
    span, exc = _run(case, data, mem)
    stack = span.events[0].attributes[EXC_STACK]
    assert "KeyError" in stack and "ValueError" in stack and "test_span_content_cases.py" in stack
    assert data["sentinel"] not in stack and "outer failure" not in stack


def _sample_span(sample):
    """A finished-span stand-in: the content rules read attributes, events,
    status and the span context."""
    from opentelemetry.sdk.trace import Event

    class Span:
        name = "sample"

        def __init__(self):
            self._attributes = dict(sample["attributes"])
            self._events = tuple(Event(e["name"], attributes=dict(e["attributes"])) for e in sample["events"])
            self._status = Status(StatusCode[sample["status"]["code"]], sample["status"]["description"])

        attributes = property(lambda self: self._attributes)
        events = property(lambda self: self._events)
        status = property(lambda self: self._status)

        def get_span_context(self):
            return trace.SpanContext(1, 2, False)

    return Span()


def test_sample():
    data = _load()["samples"][LANG]
    out = _pipeline.apply_content_rules(_sample_span(data["on"]), _pipeline.Pipeline(capture_content=False))
    assert dict(out.attributes) == data["off"]["attributes"]
    assert [[e.name, dict(e.attributes)] for e in out.events] == [[e["name"], e["attributes"]] for e in data["off"]["events"]]
    assert out.status.status_code.name == data["off"]["status"]["code"]
    assert out.status.description == data["off"]["status"]["description"]
    # Content on: the very same span.
    on = _sample_span(data["on"])
    assert _pipeline.apply_content_rules(on, _pipeline.Pipeline(capture_content=True)) is on


def test_failure_path_has_no_status_text(mem):
    """A span the rules cannot process leaves with no events, no error text
    and no status text (content off)."""
    sample = _load()["samples"][LANG]["on"]
    out = _pipeline._strip_all(_sample_span(sample), _pipeline.Pipeline(capture_content=False))
    assert not out.events
    assert out.status.status_code == StatusCode.ERROR and not out.status.description
    assert not [k for k in out.attributes if K.is_error_text_key(k)]


def test_experiment_row_posts_the_type_alone():
    from superbased_sdk import _experiments

    res = _experiments.ItemResult(item_id="i", input=None, error="ValueError: card SENTINEL-4242 declined")
    sb._CAPTURE_CONTENT = False
    try:
        assert _experiments._result_row("i", res)["error"] == "ValueError"
    finally:
        sb._CAPTURE_CONTENT = True
    assert _experiments._result_row("i", res)["error"] == "ValueError: card SENTINEL-4242 declined"


def test_experiment_item_span_has_no_message(mem):
    from superbased_sdk import _experiments

    sentinel = _load()["sentinel"]
    sb.init(exporter=mem, capture_content=False)

    def task(_input):
        raise ValueError(f"card {sentinel} declined")

    res = _experiments._run_item(task, [], {"item_id": "i1", "input": "x"}, "run", "")
    assert sentinel in res.error  # the caller's own result keeps the message
    assert sb.flush(5)
    (span,) = [s for s in mem.get_finished_spans() if s.name == "experiment run"]
    assert not [t for t in _texts(span) if sentinel in t]
    assert span.status.description == "ValueError"
    assert span.events[0].attributes[EXC_TYPE] == "ValueError"
