"""The Python runner of sdk/contract/collector-cases.json (logs, uncaught
exceptions and runtime metrics; contract
docs/plans/plane-a-sdk-buildout/contracts/collectors.md).

Every section that lists python runs here. A section with no Python runner
fails TestCoverage, so a new section cannot be skipped by accident. The
cases drive the SDK's own code paths: the option resolver, the root logging
handler, the logs pipeline (with a clock and an HTTP seam), the exception
hooks, the OTLP encoder and, when the apm add-on is installed, the runtime
metrics provider.
"""

import _thread
import contextlib
import gzip
import json
import logging
import os
import re
import sys
import threading
import traceback
import types
from datetime import datetime, timezone

import pytest

import superbased_sdk as sb
from superbased_sdk import _apm, _collectors as C, _export, _http, _logs, _metrics, _pipeline

CASES = os.path.join(os.path.dirname(__file__), "..", "..", "contract", "collector-cases.json")


def _doc():
    if not os.path.exists(CASES):
        pytest.skip("sdk/contract is not beside this copy of the package (an sdist)")
    with open(CASES, encoding="utf-8") as f:
        return json.load(f)


def _section(name):
    return _doc()[name]


def _python(items):
    return [c for c in items if "python" in c.get("sdks", ["python"])]


def _cases(name):
    return _python(_section(name)["cases"])


def _ids(name):
    if not os.path.exists(CASES):
        return [pytest.param(None, marks=pytest.mark.skip(reason="no contract"))]
    with open(CASES, encoding="utf-8") as f:
        doc = json.load(f)
    return [pytest.param(c, id=c.get("name", str(i))) for i, c in enumerate(_python(doc[name]["cases"]))]


# The sections this file runs (TestCoverage checks the list against the file).
RUNS = {
    "options",
    "log_modes",
    "level_mapping",
    "rate_cap",
    "dedup",
    "drop_summary",
    "self_loop_guard",
    "log_record",
    "exceptions",
    "stacktrace_cap",
    "uncaught",
    "content",
    "destination",
    "export_refusals",
    "serverless",
    "runtime_metrics",
    "addon",
    "diagnostics",
    "install_weight",  # tests/test_install_weight.py
}


class TestCoverage:
    def test_every_python_section_has_a_runner(self):
        doc = _doc()
        python = {k for k, v in doc.items() if isinstance(v, dict) and "python" in v.get("sdks", [])}
        assert python - RUNS == set(), "sections with no Python runner: %s" % sorted(python - RUNS)


# --- helpers ---------------------------------------------------------------------------


class Clock:
    def __init__(self, t=0):
        self.t = t

    def __call__(self):
        return self.t


LEVEL_OF = {1: 5, 5: logging.DEBUG, 9: logging.INFO, 13: logging.WARNING, 17: logging.ERROR, 21: logging.CRITICAL}


def make_pipe(clock=None, post=None, wall=None, **opts):
    """A pipeline with no worker thread: records stay queued until a test exports."""
    args = {"logs": opts.pop("logs", "all"), "log_level": opts.pop("log_level", "TRACE")}
    args.update({k: opts.pop(k) for k in list(opts) if k in ("log_rate", "log_body_max_chars", "log_attributes")})
    o = C.resolve_options({}, **args)
    return _logs.Pipeline(
        o,
        url="https://gw.example.com/v1/logs",
        headers={"Authorization": "Bearer ik_1.secret"},
        resource={"service.name": "checkout", "process.command_line": "python app.py --token=x"},
        now_ms=clock or Clock(),
        wall=wall,
        post=post or (lambda *a: _http.Response(status=200)),
        start_worker=False,
        **opts,
    )


def record(logger, severity, template, args=(), **extra):
    rec = logging.makeLogRecord(
        {"name": logger, "levelno": LEVEL_OF[severity], "levelname": logging.getLevelName(LEVEL_OF[severity]), "msg": template, "args": args}
    )
    rec.__dict__.update(extra)
    return rec


def queued(pipe):
    return list(pipe._queue)


def decode(items, resource):
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

    req = ExportLogsServiceRequest()
    req.ParseFromString(_logs.encode(items, resource))
    return req


def attrs_of(pb_record):
    out = {}
    for kv in pb_record.attributes:
        v = kv.value
        out[kv.key] = v.string_value if v.HasField("string_value") else (v.int_value if v.HasField("int_value") else v)
    return out


def expand(spec):
    """A body or value spec: a string, or {"repeat", "times", "suffix"}."""
    if isinstance(spec, dict):
        return spec["repeat"] * spec["times"] + spec.get("suffix", "")
    return spec


class Recorder:
    """A post seam: records each call and answers from a script."""

    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer or (lambda url, data, headers: _http.Response(status=200))

    def __call__(self, url, data, headers, timeout):
        self.calls.append((url, data, dict(headers)))
        return self.answer(url, data, headers)


@pytest.fixture
def sdk_warnings(caplog):
    caplog.set_level(logging.INFO, logger="superbased_sdk")

    def count(level=logging.WARNING, containing=""):
        return len([r for r in caplog.records if r.name == "superbased_sdk" and r.levelno == level and containing in r.getMessage()])

    return count


# --- options, modes, levels -----------------------------------------------------------


@pytest.mark.parametrize("case", _ids("options"))
def test_options(case):
    args = dict(case["args"])
    if "metrics_interval_ms" in args:
        args["metrics_interval"] = args.pop("metrics_interval_ms") / 1000.0
    want = case["want"]
    if want.get("error"):
        with pytest.raises(ValueError):
            C.resolve_options(case["env"], **args)
        # init() refuses it too, before it changes anything.
        with pytest.raises(ValueError):
            sb.init(exporter=_null_exporter(), **args)
        return
    o = C.resolve_options(case["env"], **args)
    for k, v in want.items():
        if k == "warnings":
            assert len(o.warnings) == len(v), o.warnings
            for name in v:
                assert any(name in w for w in o.warnings), (name, o.warnings)
        elif k == "log_burst":
            assert o.log_burst == v
        else:
            assert getattr(o, k) == v, (k, getattr(o, k), v)


def _null_exporter():
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    return InMemorySpanExporter()


def test_options_table_matches_the_resolver():
    for row in _section("options")["table"]:
        if "python" not in row.get("sdks", ["python"]):
            continue
        name = row["option"]
        if name in C.INT_OPTIONS:
            env, lo, hi, default = C.INT_OPTIONS[name]
            assert (env, lo, hi, default) == (row["env"], row["min"], row["max"], row["default"])
    assert C.LEVEL_NAMES == _section("options")["level_names"]
    assert list(C.LOG_MODES) == [m["mode"] for m in _section("log_modes")["modes"]]
    assert C.DEFAULT_FLOORS == {m["mode"]: m["default_floor"] for m in _section("log_modes")["modes"]}


@pytest.mark.parametrize("case", _ids("log_modes"))
def test_log_modes(case):
    o = C.resolve_options({}, logs=case["mode"], log_level=case.get("log_level"))
    assert C.select(o.logs, o.log_floor, case["severity"], case["span"]) == (case["want"] == "export")


def test_log_modes_through_the_handler():
    """trace mode: an INFO record inside a sampled span is queued, outside it is not."""
    from opentelemetry.sdk.trace import TracerProvider

    pipe = make_pipe(logs="trace", log_level=None)
    tracer = TracerProvider().get_tracer("t")
    with tracer.start_as_current_span("llm"):
        pipe.offer_record(record("app", 9, "inside"))
    pipe.offer_record(record("app", 9, "outside"))
    assert [it.body for it in queued(pipe)] == ["inside"]


def test_level_mapping():
    pipe = make_pipe(log_level="DEBUG")
    for row in _section("level_mapping")["rows"]:
        if row["sdk"] != "python":
            continue
        levelno = getattr(logging, row["level"])
        assert C.severity_of(levelno) == row["severity"], row
        rec = logging.makeLogRecord({"name": "app", "levelno": levelno, "levelname": logging.getLevelName(levelno), "msg": row["level"]})
        pipe.offer_record(rec)
        item = queued(pipe)[-1]
        assert (item.severity, item.severity_text) == (row["severity"], row["severity_text"])


# --- volume -----------------------------------------------------------------------------


def label_trace_id(label):
    """The contract's trace id for a span label: its UTF-8 bytes in hex,
    left-padded to 32 characters."""
    return int(label.encode("utf-8").hex().rjust(32, "0"), 16)


@contextlib.contextmanager
def in_span(spec):
    """Run inside the contract's span: "trace:<label>" (sampled),
    "unsampled:<label>", or none."""
    if not spec or spec == "none":
        yield
        return
    from opentelemetry import trace
    from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

    kind, label = spec.split(":", 1)
    flags = TraceFlags(TraceFlags.SAMPLED if kind == "trace" else TraceFlags.DEFAULT)
    sc = SpanContext(trace_id=label_trace_id(label), span_id=0x51, is_remote=False, trace_flags=flags)
    with trace.use_span(NonRecordingSpan(sc)):
        yield


def expand_records(case):
    """The case's records, with ``fill`` distinct records inserted."""
    recs = list(case["records"])
    f = case.get("fill")
    if f:
        recs[f["before"] : f["before"]] = [[f["at_ms"], "app", 17, "fill-%d" % i] for i in range(f["count"])]
    return recs


def _run_records(pipe, clock, records):
    for r in records:
        t, logger, sev, template = r[0], r[1], r[2], r[3]
        args = ()
        if len(r) > 4 and r[4] is not None:
            m = re.fullmatch(re.escape(template).replace(re.escape("%s"), "(.*)"), r[4])
            args = m.groups() if m else ()
        clock.t = t
        with in_span(r[5] if len(r) > 5 else None):
            pipe.offer_record(record(logger, sev, template, args))


def _counts(pipe):
    return {"kept": len(queued(pipe)), **pipe.pending}


def _rate_offers(case):
    """The case's records in time order (group order at the same time):
    (t, severity, template), every template distinct."""
    offers = []
    for gi, g in enumerate(case["groups"]):
        for i in range(g["count"]):
            offers.append((g["at_ms"] + i * g["every_ms"], gi, i, g.get("severity", 17)))
    offers.sort()
    return [(t, sev, "r%d-%d" % (gi, i)) for t, gi, i, sev in offers]


@pytest.mark.parametrize("case", _ids("rate_cap"))
def test_rate_cap(case):
    clock = Clock()
    pipe = make_pipe(clock, log_rate=case["log_rate"], logs="all", log_level="TRACE")
    for t, sev, template in _rate_offers(case):
        clock.t = t
        pipe.offer_record(record("app", sev, template))
    got = _counts(pipe)
    want = case["want"]
    assert (got["kept"], got["rate_cap"]) == (want["kept"], want["rate_cap"])
    if "kept_error" in want:
        assert sum(1 for q in queued(pipe) if q.severity >= C.SEV_ERROR) == want["kept_error"]


def test_rate_cap_units_per_token():
    sec = _section("rate_cap")
    assert C.UNITS_PER_TOKEN == sec["units_per_token"]
    assert C.RESERVE_DIVISOR == sec["reserve_divisor"]
    for row in sec["reserve_cases"]:
        assert C.reserve_tokens(row["log_rate"]) == row["reserve"], row


@pytest.mark.parametrize("case", _ids("dedup"))
def test_dedup(case):
    clock = Clock()
    pipe = make_pipe(clock, log_rate=case["log_rate"], logs=case.get("logs", "all"))
    if "generate" in case:
        g = case["generate"]
        recs = [[i * g["every_ms"], "app", 17, "k%d" % i] for i in range(g["distinct_keys"])]
        recs.append([g["distinct_keys"] * g["every_ms"], "app", 17, "k%d" % g["then_repeat_key"]])
    else:
        recs = expand_records(case)
    _run_records(pipe, clock, recs)
    got = _counts(pipe)
    want = case["want"]
    assert (got["kept"], got["duplicate"], got["rate_cap"]) == (want["kept"], want["duplicate"], want["rate_cap"])


def test_twenty_traces_in_one_minute_each_arrive(monkeypatch):
    """Ruling L-495 7, end to end through ``logging``: 20 sampled traces in
    one minute each log the same INFO line and the same handled exception
    with its stack; all 40 records arrive, each with its own trace, and no
    drop summary follows (contract dedup and drop_summary cover a repeat
    inside one trace)."""
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
    from opentelemetry.sdk.trace import TracerProvider

    clock = Clock()
    rec = Recorder()
    pipe = make_pipe(clock, post=rec, logs="trace", log_level=None)
    monkeypatch.setattr(_logs, "_ACTIVE", pipe)
    log = logging.getLogger("l495.app")
    log.propagate, log.level = False, logging.DEBUG
    handler = _logs.Handler()
    log.addHandler(handler)
    tracer = TracerProvider().get_tracer("t")
    try:
        for i in range(20):
            clock.t = i * 3000
            with tracer.start_as_current_span("question"):
                log.info("question received")
                try:
                    raise KeyError("missing")
                except KeyError:
                    log.exception("lookup %s failed", i)
    finally:
        log.removeHandler(handler)
    assert C.summary_total(pipe.pending) == 0
    clock.t = 60000
    assert pipe.summary_due() is None
    assert pipe.shutdown(2.0)
    records = []
    for call in rec.calls:
        req = ExportLogsServiceRequest()
        req.ParseFromString(gzip.decompress(call[1]))
        for sl in req.resource_logs[0].scope_logs:
            records += [(sl.scope.name, lr) for lr in sl.log_records]
    assert [scope for scope, _ in records] == ["l495.app"] * 40
    infos = [lr for _, lr in records if lr.body.string_value == "question received"]
    errors = [lr for _, lr in records if lr.severity_number == 17]
    assert len(infos) == 20 and len(errors) == 20
    assert len({lr.trace_id for lr in infos}) == 20
    assert len({lr.trace_id for lr in errors}) == 20


def test_uncaught_in_a_trace_is_keyed_by_the_trace():
    """An uncaught exception follows the same rule: once per trace inside a
    sampled trace, once a minute outside one."""
    clock = Clock()
    pipe = make_pipe(clock, logs="errors")
    for label in ("a", "b", "a", None, None):
        try:
            raise ValueError("boom")
        except ValueError:
            with in_span("trace:" + label if label else None):
                pipe.offer_uncaught(*sys.exc_info(), 21, "FATAL")
    assert (len(queued(pipe)), pipe.pending["duplicate"]) == (3, 2)


def test_dedup_limits():
    s = _section("dedup")
    assert (C.DEDUP_WINDOW_MS, C.DEDUP_MAX_KEYS) == (s["window_ms"], s["max_keys"])


@pytest.mark.parametrize("case", _ids("drop_summary"))
def test_drop_summary(case):
    s = _section("drop_summary")
    clock = Clock()
    pipe = make_pipe(clock, log_rate=case["log_rate"], logs=case.get("logs", "all"))
    _run_records(pipe, clock, expand_records(case))
    got = []
    for tick in case["ticks"]:
        clock.t = tick
        item = pipe.summary_due()
        if item is not None:
            got.append((tick, item))
    assert len(got) == len(case["want"])
    for (tick, item), want in zip(got, case["want"]):
        assert tick == want["at_ms"]
        assert (item.scope, item.severity, item.severity_text) == (s["scope_name"], s["severity"], s["severity_text"])
        reasons = [r["text"].format(n=want[r["key"]], log_rate=case["log_rate"]) for r in s["reasons"] if want[r["key"]] > 0]
        assert item.body == s["body_format"].format(total=want["total"], reasons=s["reasons_separator"].join(reasons))
        assert item.body == C.summary_body(want, case["log_rate"])
        assert sorted(item.attrs) == sorted(s["attributes"])
        for k in ("rate_cap", "duplicate", "queue_full", "paused"):
            assert item.attrs["sbo.logs.dropped." + k] == want[k]


def test_drop_summary_reasons_match_the_contract():
    s = _section("drop_summary")
    assert C.SUMMARY_BODY == s["body_format"]
    assert C.SUMMARY_REASONS_SEPARATOR == s["reasons_separator"]
    assert [list(r) for r in C.SUMMARY_REASONS] == [[r["key"], r["text"]] for r in s["reasons"]]


def test_drop_summary_held_while_paused_and_sent_after():
    clock = Clock()
    pipe = make_pipe(clock, log_rate=1)
    _run_records(pipe, clock, [[0, "app", 17, x] for x in "abc"])
    pipe.signal.state, pipe.signal.pause_until_ms = C.STATE_PAUSED, 90000
    clock.t = 60000
    assert pipe.summary_due() is None
    clock.t = 120000
    item = pipe.summary_due()
    assert item is not None and item.attrs["sbo.logs.dropped.rate_cap"] == 1


def test_drop_summary_bypasses_the_rules_and_one_goes_at_shutdown():
    clock = Clock()
    rec = Recorder()
    pipe = make_pipe(clock, post=rec, log_rate=1, logs="errors")
    _run_records(pipe, clock, [[0, "app", 17, x] for x in "abcd"])
    assert pipe.shutdown(2.0)
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

    req = ExportLogsServiceRequest()
    req.ParseFromString(gzip.decompress(rec.calls[-1][1]))
    scopes = {sl.scope.name: [lr for lr in sl.log_records] for sl in req.resource_logs[0].scope_logs}
    assert len(scopes["superbased"]) == 1
    assert "Over the rate cap of 1 a minute: 2 " in scopes["superbased"][0].body.string_value


# --- the self-loop guard -----------------------------------------------------------------


@pytest.mark.parametrize("case", _ids("self_loop_guard"))
def test_self_loop_guard(case):
    rules = _section("self_loop_guard")["rules"]["python"]
    assert list(C.DROP_LOGGER_PREFIXES) == rules["drop_logger_prefixes"]
    pipe = make_pipe()
    _logs.start(pipe)
    handler = _logs._HANDLER
    before = _logs.STATS.snapshot()["logs_dropped"]["self"]
    rec = record(case["logger"], 17, case["message"])
    _export._tls.inside = case["in_export"]
    try:
        handler.handle(rec)
    finally:
        _export._tls.inside = False
    after = _logs.STATS.snapshot()["logs_dropped"]["self"]
    if case["want"] == "self":
        assert after == before + 1 and not queued(pipe)
    else:
        assert after == before and len(queued(pipe)) == 1


def test_self_loop_guard_suppress_instrumentation_context():
    """OpenTelemetry's exporters run with the suppress-instrumentation key set."""
    from opentelemetry import context

    pipe = make_pipe()
    _logs.start(pipe)
    token = context.attach(context.set_value(_logs._SUPPRESS_KEY, True))
    try:
        _logs._HANDLER.handle(record("urllib3.connectionpool", 17, "Retrying"))
    finally:
        context.detach(token)
    assert not queued(pipe)
    assert _logs.STATS.snapshot()["logs_dropped"]["self"] == 1


# --- the record --------------------------------------------------------------------------


@pytest.mark.parametrize("case", _ids("log_record"))
def test_log_record(case):
    from opentelemetry.sdk.trace import TracerProvider

    s = _section("log_record")
    r = case["record"]
    pipe = make_pipe(log_attributes=case["log_attributes"])
    m = re.fullmatch(re.escape(r["template"]).replace(re.escape("%s"), "(.*)"), r["message"])
    rec = record(r["logger"], r["severity"], r["template"], m.groups() if m else (), **r.get("extras", {}))
    if r["span"] == "sampled":
        with TracerProvider().get_tracer("t").start_as_current_span("llm"):
            pipe.offer_record(rec)
    else:
        pipe.offer_record(rec)
    req = decode(queued(pipe), pipe.resource)
    rl = req.resource_logs[0]
    res = {kv.key for kv in rl.resource.attributes}
    assert "service.instance.id" in res
    assert not res & set(_section("runtime_metrics")["forbidden_resource_attributes"])
    sl = rl.scope_logs[0]
    pb = sl.log_records[0]
    want = case["want"]
    assert sl.scope.name == want["scope_name"]
    assert pb.body.string_value == want["body"]
    assert (len(pb.trace_id) == 16 and len(pb.span_id) == 8) == want["has_trace_id"]
    if hasattr(pb, "event_name"):
        assert pb.event_name == ""
    got = attrs_of(pb)
    if want.get("attribute_keys_subset_of"):
        assert set(got) <= set(s[want["attribute_keys_subset_of"]])
    for k in want.get("absent_attributes", []):
        assert k not in got
    for k, v in want.get("present_attributes", {}).items():
        assert got[k] == v


def test_log_record_queue_limits():
    q = _section("log_record")["queue"]
    assert (_logs.MAX_QUEUE_SIZE, _logs.MAX_EXPORT_BATCH, int(_logs.SCHEDULE_DELAY_S * 1000)) == (
        q["max_queue_size"],
        q["max_export_batch_size"],
        q["schedule_delay_ms"],
    )
    assert sorted(C.ALLOWED_ATTRIBUTES) == sorted(_section("log_record")["allowed_attributes"])


def test_queue_full_is_counted():
    clock = Clock()
    pipe = make_pipe(clock, log_rate=10000)
    for i in range(_logs.MAX_QUEUE_SIZE + 3):
        clock.t = i  # a fresh token every record
        pipe.offer_record(record("app", 17, "q%d" % i))
    assert len(queued(pipe)) == _logs.MAX_QUEUE_SIZE
    assert pipe.pending["queue_full"] == 3


# --- exceptions and the stack cap ------------------------------------------------------------

PY_FRAME = re.compile(r'^\s*File "([^"]+)", line (\d+), in (.+?)\s*$')  # obslog's python rule


def top_frame(stack):
    """The innermost frame as the server reads a Python stack: the last match."""
    last = None
    for line in stack.split("\n")[:400]:
        m = PY_FRAME.match(line)
        if m:
            last = m
    return (last.group(3), os.path.basename(last.group(1))) if last else None


def top_frame_at(stack):
    """top_frame with the line number."""
    last = None
    for line in stack.split("\n")[:400]:
        m = PY_FRAME.match(line)
        if m:
            last = m
    return (last.group(3), os.path.basename(last.group(1)), int(last.group(2))) if last else None


def _frames(block):
    return [(os.path.basename(m.group(1)), m.group(3)) for m in (PY_FRAME.match(x) for x in block.split("\n")) if m]


def _code_module(path, name, header, body, line):
    """A module compiled from source that names ``path``: ``header`` at the
    top, ``body`` placed so that its last line is line ``line`` (the frame's
    line in the sample)."""
    head = header.split("\n") if header else []
    lines = body.split("\n")
    first = line - len(lines) + 1
    assert first > len(head), (path, line)
    src = "\n".join(head + [""] * (first - 1 - len(head)) + lines) + "\n"
    mod = types.ModuleType(name)
    exec(compile(src, path, "exec"), mod.__dict__)  # noqa: S102 - test fixture source
    return mod


def _sample_frames(block):
    return [(m.group(1), int(m.group(2)), m.group(3)) for m in (PY_FRAME.match(x) for x in block.split("\n")) if m]


def _render(sample, capture_content=True):
    """Raise the same exception through code compiled with the sample's own
    paths, line numbers and functions; returns the SDK's (type, message,
    stacktrace). The runner's own frame is left out of the traceback, as the
    sample has none."""
    stack = sample["attributes"]["exception.stacktrace"]
    blocks = stack.split("\nDuring handling of the above exception, another exception occurred:\n\n")
    frames = _sample_frames(blocks[-1])
    etype = sample["attributes"]["exception.type"]
    mod_name, _, cls = etype.rpartition(".")
    message = sample["attributes"]["exception.message"]
    cause = None
    if len(blocks) > 1:
        cpath, cline, cfunc = _sample_frames(blocks[0])[-1]
        ctype, _, cmsg = blocks[0].rstrip("\n").split("\n")[-1].partition(": ")
        cmod = _code_module(cpath, os.path.basename(cpath)[:-3], "", "def %s(x):\n    raise %s(%r)" % (cfunc, ctype, cmsg), cline)
        cause = getattr(cmod, cfunc)
    callee = None
    for i, (path, line, func) in reversed(list(enumerate(frames))):
        name = os.path.basename(path)[:-3]
        header = "class %s(Exception):\n    pass" % cls if mod_name and name == mod_name else ""
        if i == len(frames) - 1:
            exc = cls if mod_name else etype
            if cause is not None:
                body = "def %s(x):\n    try:\n        CAUSE(x)\n    except Exception:\n        raise %s(%r)" % (func, exc, message)
            else:
                body = "def %s(x):\n    raise %s(%r)" % (func, exc, message)
        else:
            body = "def %s(x):\n    return NEXT(x)" % func
        mod = _code_module(path, name, header, body, line)
        mod.CAUSE, mod.NEXT = cause, callee
        callee = getattr(mod, func)
    try:
        callee(None)
    except Exception as e:  # noqa: BLE001
        if e.__context__ is not None:  # the cause's frames from its own raise down, as in the sample
            e.__context__.__traceback__ = e.__context__.__traceback__.tb_next
        return C.exception_fields(type(e), e, e.__traceback__.tb_next, capture_content)
    raise AssertionError("did not raise")


@pytest.mark.parametrize("sample", [s for s in _section("exceptions")["samples"] if s["sdk"] == "python"] if os.path.exists(CASES) else [], ids=lambda s: s["name"])
def test_exceptions(sample):
    etype, message, stack = _render(sample)
    want = sample["want"]
    assert etype == want["type"]
    assert message == sample["attributes"]["exception.message"]
    assert want["frame_source"] == "stacktrace" and 'File "' in stack
    want_fn, _, rest = want["top_frame"].partition(" (")
    want_file = os.path.basename(rest.split(":")[0])
    assert top_frame(stack) == (want_fn, want_file)
    if "During handling" in sample["attributes"]["exception.stacktrace"]:
        assert "During handling of the above exception" in stack


@pytest.mark.parametrize("sample", [s for s in _section("exceptions")["samples"] if s["sdk"] == "python"] if os.path.exists(CASES) else [], ids=lambda s: s["name"])
def test_exceptions_content_off(sample):
    """capture_content off: the stack the SDK builds is the sample's
    content_off stack, byte for byte, and holds no message."""
    etype, _, stack = _render(sample, capture_content=False)
    off = sample["content_off"]
    assert etype == off["exception.type"]
    assert "exception.message" not in off
    assert stack == off["exception.stacktrace"]
    assert sample["attributes"]["exception.message"] not in stack


SENT = "SENTINEL-4242"


def _structural(text):
    """The lines the server and a reader rely on: frames, the traceback
    headers, the chain sentences, group separators and recursion folds."""
    marks = ("Traceback (most recent call last)", "above exception", "----------------", "[Previous line", "max_group_depth", "more exception")
    return [x for x in text.splitlines() if PY_FRAME.match(x) or any(m in x for m in marks)]


def _chain():
    try:
        try:
            raise OSError("reset " + SENT)
        except OSError as c0:
            raise ValueError("card " + SENT) from c0
    except ValueError:
        raise KeyError(SENT)  # noqa: B904 - the context chain is the point


def _suppressed():
    try:
        raise OSError(SENT)
    except OSError:
        raise ValueError(SENT) from None


def _recurse(n):
    if n == 0:
        raise RecursionError(SENT)
    return _recurse(n - 1)


def _syntax():
    compile("x = (" + SENT, "<string>", "exec")


def _cycle():
    a, b = ValueError("a " + SENT), TypeError("b " + SENT)
    a.__cause__, b.__cause__ = b, a
    raise a


def _notes():
    e = ValueError(SENT)
    if hasattr(e, "add_note"):
        e.add_note("note " + SENT)
    raise e


def _source_line():
    raise ValueError("card " + SENT + " declined")  # the source line repeats the message


def _group():
    errs = []
    for i in range(3):
        try:
            raise ValueError("leaf %d %s" % (i, SENT))
        except ValueError as e:
            errs.append(e)
    inner = ExceptionGroup("inner " + SENT, errs)  # noqa: F821 - Python 3.11+
    try:
        raise ExceptionGroup("outer " + SENT, [inner, TypeError(SENT)])  # noqa: F821
    except ExceptionGroup as g:  # noqa: F821
        raise RuntimeError(SENT) from g


def _wide_group():
    raise ExceptionGroup(SENT, [ValueError(str(i) + SENT) for i in range(20)])  # noqa: F821


def _deep_group():
    e = ValueError(SENT)
    for i in range(13):
        e = ExceptionGroup("d%d %s" % (i, SENT), [e])  # noqa: F821
    raise e


_SHAPES = [_chain, _suppressed, lambda: _recurse(9), _syntax, _cycle, _notes, _source_line]
if sys.version_info >= (3, 11):
    _SHAPES += [_group, _wide_group, _deep_group]


@pytest.mark.parametrize("raiser", _SHAPES, ids=lambda f: f.__name__)
def test_stack_without_messages(raiser):
    """Off, every message, note and source line is gone and the structure
    the server reads (the frames, the chain, the groups) is the traceback
    module's own, line for line."""
    try:
        raiser()
    except BaseException as e:  # noqa: BLE001
        on = "".join(traceback.format_exception(type(e), e, e.__traceback__))
        etype, message, off = C.exception_fields(type(e), e, e.__traceback__, capture_content=False)
        assert SENT in on and SENT not in off, off
        assert _structural(off) == _structural(on)
        # A bare exception group's frames carry the "|" margin, which the
        # server's rule does not read: unparsed on and off alike.
        assert top_frame(off) == top_frame(on)
        assert top_frame(off) is not None or raiser in (_wide_group, _deep_group)
        assert C.exception_fields(type(e), e, e.__traceback__) == (etype, message, on)  # on: unchanged
        return
    raise AssertionError("did not raise")


def test_stack_without_messages_unraised():
    """An exception that was never raised has no frames: its type alone."""
    assert C.stack_without_messages(ValueError, ValueError(SENT), None) == "ValueError\n"
    assert C.stack_without_messages(KeyError, KeyError(SENT), None) == "KeyError\n"


def test_exception_type_names():
    assert C.exception_type_name(ValueError) == "ValueError"
    assert C.exception_type_name(json.JSONDecodeError) == "json.decoder.JSONDecodeError"

    class Local(Exception):
        pass

    assert C.exception_type_name(Local).endswith("test_exception_type_names.<locals>.Local")


def _deep(n):
    # Two functions in turn: the traceback module folds repeats of one frame.
    if n == 0:
        raise RuntimeError("bottom")
    return _deep_b(n - 1)


def _deep_b(n):
    return _deep(n - 1)


def test_stacktrace_cap():
    s = _section("stacktrace_cap")
    assert "python" in s["innermost_last"]
    assert (C.STACK_MAX_LINES, C.STACK_MAX_CHARS, C.STACK_MARKER_HEAD) == (s["max_lines"], s["max_chars"], s["marker_head"])
    try:
        _deep(400)
    except RuntimeError as e:
        _, _, stack = C.exception_fields(type(e), e, e.__traceback__)
        tb = e.__traceback__
        while tb.tb_next is not None:
            tb = tb.tb_next
        raised_at = ("_deep", "test_collector_cases.py", tb.tb_lineno)
    capped = C.cap_stacktrace(stack)
    assert capped.startswith(s["marker_head"])
    body = capped[len(s["marker_head"]) :]
    assert len(body.split("\n")) <= s["max_lines"] and len(body) <= s["max_chars"]
    # The server reads the first 400 lines: the cut is what lets it find the
    # innermost frame of a deep Python stack.
    # The frames alternate _deep and _deep_b, so the line number tells the
    # raise apart from a recursion frame (how many lines a frame takes
    # differs between Python versions: 3.11 and 3.12 add caret lines).
    assert top_frame_at(capped) == raised_at
    assert top_frame_at(stack) != raised_at
    assert capped.endswith("RuntimeError: bottom\n")
    # The chars bound alone: 50 lines of 1,000 characters.
    long = "\n".join("x" * 1000 for _ in range(50))
    cut = C.cap_stacktrace(long)
    assert cut.startswith(s["marker_head"]) and len(cut) == len(s["marker_head"]) + s["max_chars"]
    assert cut.endswith(long[-100:])
    # Within both bounds: unchanged.
    small = "Traceback (most recent call last):\n  File \"a.py\", line 1, in f\nValueError: x\n"
    assert C.cap_stacktrace(small) == small


# --- uncaught exceptions ------------------------------------------------------------------------


def _uncaught_records(stub):
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

    out = []
    for r in stub.requests:
        if r["path"] == "/v1/logs":
            req = ExportLogsServiceRequest()
            req.ParseFromString(gzip.decompress(r["raw"]))
            for rl in req.resource_logs:
                for sl in rl.scope_logs:
                    out += [(sl.scope.name, lr) for lr in sl.log_records]
    return out


def _online(stub, **kw):
    stub.route("GET", "/v1/sdk/whoami", {"app": {"can_send_logs": True}})
    return sb.init(exporter=_null_exporter(), destination="online", org_url=stub.url, api_key="ik_1.secret", **kw)


# The runtime's own thread hook: threading.__excepthook__ only exists from
# Python 3.10; on 3.9 the same hook is _thread._excepthook.
_THREAD_DEFAULT_HOOK = getattr(threading, "__excepthook__", None) or getattr(_thread, "_excepthook", threading.excepthook)


@pytest.mark.parametrize("case", _ids("uncaught"))
def test_uncaught(case, stub, monkeypatch, capsys):
    hooks = _section("uncaught")["hooks"]["python"]
    thread = case.get("thread_hook", False)
    calls = []
    if case["previous_hook"]:
        monkeypatch.setattr(sys, "excepthook", lambda *a: calls.append(a))
        monkeypatch.setattr(threading, "excepthook", lambda a: calls.append(a))
    else:
        monkeypatch.setattr(sys, "excepthook", sys.__excepthook__)
        monkeypatch.setattr(threading, "excepthook", _THREAD_DEFAULT_HOOK)
    kw = {"logs": case["mode"]}
    if case.get("log_level"):
        kw["log_level"] = case["log_level"]
    if case.get("log_rate"):
        kw["log_rate"] = case["log_rate"]
    for _ in range(case.get("init_calls", 1)):
        _online(stub, **kw)
    _apm.wait_whoami()
    for i in range(case.get("prior_records_at_0", 0)):
        logging.getLogger("app").error("prior " + str(i))  # distinct templates: each takes a token
    want = case["want"]
    if "hook_installed" in want:
        assert _logs.hooks_installed() == want["hook_installed"]
    try:
        raise ValueError("card declined")
    except ValueError as e:
        if thread:
            threading.excepthook(threading.ExceptHookArgs([ValueError, e, e.__traceback__, None]))
        else:
            sys.excepthook(ValueError, e, e.__traceback__)
    sb.flush(2.0)
    recs = [lr for scope, lr in _uncaught_records(stub) if scope == "superbased.uncaught"]
    assert len(recs) == want["records"]
    hook = hooks[1] if thread else hooks[0]
    for lr in recs:
        assert (lr.severity_number, lr.severity_text) == (hook["severity"], hook["severity_text"])
        assert lr.body.string_value == "ValueError: card declined"
        assert attrs_of(lr)["exception.type"] == "ValueError"
    if "previous_calls" in want:
        assert len(calls) == want["previous_calls"]
    if want.get("default_runs"):
        assert "ValueError: card declined" in capsys.readouterr().err
    if "rate_cap" in want:
        assert sb.diagnostics()["logs_dropped"]["rate_cap"] == want["rate_cap"]


def test_uncaught_shutdown_restores_only_our_hook(stub, monkeypatch):
    prev = lambda *a: None  # noqa: E731
    monkeypatch.setattr(sys, "excepthook", prev)
    _online(stub, logs="errors")
    assert sys.excepthook is _logs._sys_hook
    sb.shutdown(1.0)
    assert sys.excepthook is prev
    _online(stub, logs="errors")
    other = lambda *a: None  # noqa: E731
    sys.excepthook = other  # the app wrapped it after init
    sb.shutdown(1.0)
    assert sys.excepthook is other


def test_keyboard_interrupt_is_not_recorded(stub, monkeypatch):
    calls = []
    monkeypatch.setattr(sys, "excepthook", lambda *a: calls.append(a))
    _online(stub, logs="errors")
    sys.excepthook(KeyboardInterrupt, KeyboardInterrupt(), None)
    sb.flush(1.0)
    assert not [1 for s, _ in _uncaught_records(stub) if s == "superbased.uncaught"]
    assert len(calls) == 1


# --- content ------------------------------------------------------------------------------------


def _mask(spec):
    if not spec:
        return None
    how, _, key = spec.partition(":")

    def mask(value, k):
        if k != key:
            return value
        if how == "drop":
            return None
        if how == "upper":
            return value.upper()
        raise RuntimeError("mask failed")

    return mask


def _extras(spec):
    out = {}
    for k, v in (spec or {}).items():
        if k == "generate":
            for i in range(v["count"]):
                out["%s%0*d" % (v["key_prefix"], v["pad"], i)] = "v"
        elif isinstance(v, dict) and "key_repeat" in v:
            out[v["key_repeat"] * v["key_times"]] = v["value"]
        else:
            out[k] = expand(v)
    return out


CONTENT_WANT_KEYS = {
    "body", "exception.message", "exception.type", "stacktrace_kept", "mask_errors", "extra_keys",
    "present_attributes", "dropped_key_chars", "no_extras", "stack_unchanged", "absent_text", "stack_has_frame",
}


def _raise_cause(message):
    raise Exception(message)  # noqa: TRY002 - the contract's generic error type


@pytest.mark.parametrize("case", _ids("content"))
def test_content(case):
    s = _section("content")
    assert C.TRUNCATED_MARK == s["mark"] == _pipeline.TRUNCATED_MARK
    lim = s["extras_limits"]
    assert (C.EXTRAS_MAX_KEYS, C.EXTRAS_MAX_KEY_CHARS, C.EXTRAS_MAX_VALUE_CHARS) == (lim["max_keys"], lim["max_key_chars"], lim["max_value_chars"])
    mask_before = _pipeline.COUNTERS.snapshot().get("mask_errors", 0)
    pipe = make_pipe(
        log_body_max_chars=case.get("log_body_max_chars", 4096),
        log_attributes=case.get("log_attributes", False),
        capture_content=case.get("capture_content", True),
        mask=_mask(case.get("mask")),
    )
    body = expand(case.get("body", "x"))
    rec = record("app", 17, body.replace("%", "%%"), **_extras(case.get("extras")))
    if case.get("exception"):
        e = case["exception"]
        message = e["message"].replace("{frame_line}", case.get("frame_lines", {}).get("python", ""))
        try:
            if e.get("cause"):
                try:
                    _raise_cause(e["cause"]["message"])
                except Exception as cause:  # noqa: BLE001
                    raise {"ValueError": ValueError}[e["type"]](message) from cause
            raise {"ValueError": ValueError}[e["type"]](message)
        except Exception:  # noqa: BLE001
            rec.exc_info = sys.exc_info()
    pipe.offer_record(rec)
    pb = decode(queued(pipe), {}).resource_logs[0].scope_logs[0].log_records[0]
    got = attrs_of(pb)
    want = case["want"]
    assert set(want) <= CONTENT_WANT_KEYS, set(want) - CONTENT_WANT_KEYS
    if "body" in want:
        assert (pb.body.string_value if pb.HasField("body") else None) == (expand(want["body"]) if want["body"] is not None else None)
    for k in ("exception.message", "exception.type"):
        if k in want:
            assert got.get(k) == want[k]
    if want.get("stacktrace_kept"):
        assert "Traceback" in got["exception.stacktrace"]
    if want.get("stack_has_frame"):
        assert top_frame(got["exception.stacktrace"]) is not None
    if want.get("stack_unchanged"):
        assert got["exception.stacktrace"] == "".join(traceback.format_exception(*rec.exc_info))
    if want.get("no_extras"):
        assert set(got) <= set(C.ALLOWED_ATTRIBUTES), set(got) - set(C.ALLOWED_ATTRIBUTES)
    if "absent_text" in want:
        text = want["absent_text"]
        assert text not in (pb.body.string_value if pb.HasField("body") else "")
        assert all(text not in k and text not in str(v) for k, v in got.items()), got
    if "mask_errors" in want:
        assert _pipeline.COUNTERS.snapshot().get("mask_errors", 0) - mask_before == want["mask_errors"]
    extra_keys = sorted(k for k in got if k not in C.ALLOWED_ATTRIBUTES)
    if "extra_keys" in want:
        ek = want["extra_keys"]
        assert (extra_keys[0], extra_keys[-1], len(extra_keys)) == (ek["first"], ek["last"], ek["count"])
    for k, v in want.get("present_attributes", {}).items():
        assert got[k] == expand(v)
    if "dropped_key_chars" in want:
        assert all(len(k) < want["dropped_key_chars"] for k in got)


# --- destination, refusals, serverless, add-on ---------------------------------------------------------------


class FakeMetrics:
    """A metrics runtime for the destination cases (no add-on needed)."""

    def __init__(self, opts, *, url, headers, resource, export_timeout, post):
        self.url = url
        self.signal = _logs.Signal(C.SIGNAL_METRICS, now_ms=lambda: 0, wall=lambda: datetime.now(timezone.utc))

    def state(self):
        return self.signal.current()

    def on_whoami(self, body):
        reason = C.whoami_refuses(body, C.SIGNAL_METRICS)
        if reason:
            self.signal.refuse(reason)

    def flush(self, timeout):
        return True

    def shutdown(self, timeout):
        return True


def _plan(destination, gateway, credential):
    from superbased_sdk import _destination

    online_ready = bool(gateway and credential)
    return _destination.Plan(destination=destination, gateway_url=gateway, online_ready=online_ready, _key="ik_1.secret" if credential else "")


@pytest.mark.parametrize("case", _ids("destination"))
def test_destination(case, monkeypatch, sdk_warnings):
    asked = []

    def fake_request(method, url, **kw):
        asked.append((method, url, kw.get("headers")))
        w = case["whoami"]
        if w == "error" or w is None:
            return _http.Response(error="ConnectionError: boom")
        return _http.Response(status=200, body=w)

    monkeypatch.setattr(_http, "request", fake_request)
    rec = Recorder()
    opts = C.resolve_options({}, logs=case["logs"], metrics=case["metrics"])
    logs_state, metrics_state, notes = _apm.configure(
        opts,
        _plan(case["destination"], case["gateway"], case["credential"]),
        {},
        resource={"service.name": "checkout"},
        capture_content=True,
        mask=None,
        export_timeout=1.0,
        shutdown_timeout=1.0,
        api_timeout=1.0,
        post=rec,
        runtime=C.Runtime(online=case["destination"] != "local" and case["credential"], addon=True, python_ok=True),
        metrics_factory=FakeMetrics,
    )
    _apm.wait_whoami()
    want = case["want"]
    states = _apm.collector_states()
    assert states["logs"] == want["logs_state"]
    assert states["exceptions"] == want["logs_state"]
    assert states["metrics"] == want["metrics_state"]
    if "notes" in want:
        assert len(notes) == want["notes"]
    if "warnings" in want:
        assert sdk_warnings() == want["warnings"]
    if asked:
        assert asked == [("GET", case["gateway"] + "/v1/sdk/whoami", {"Authorization": "Bearer ik_1.secret"})]
    if want.get("logs_url"):
        pipe = _logs.active()
        pipe.offer_record(record("app", 17, "x"))
        assert pipe.flush(1.0)
        assert [c[0] for c in rec.calls] == [want["logs_url"]]
        assert rec.calls[0][2]["Authorization"] == "Bearer ik_1.secret"
    if "local_log_exports" in want:
        assert all(c[0].startswith(case["gateway"]) for c in rec.calls)
    if want.get("metrics_url"):
        assert _metrics.active().url == want["metrics_url"]


def _response(case):
    raw = json.dumps(case["body"]).encode()
    return _http.Response(status=case["status"], body=case["body"], headers={k.lower(): v for k, v in case["headers"].items()}, raw=raw)


@pytest.mark.parametrize("case", _ids("export_refusals"))
def test_export_refusals(case, sdk_warnings):
    assert C.LOGS_QUOTA_CODE == _section("export_refusals")["logs_quota_code"]
    now = case.get("now", "2026-12-14T12:00:00Z")
    wall = lambda: C.parse_rfc3339(now)  # noqa: E731
    clock = Clock(1000)
    want = case["want"]
    if case["signal"] == "metrics":
        signal = _metrics_refusal(case, clock, wall)
    else:
        rec = Recorder(lambda *a: _response(case))
        pipe = make_pipe(clock, post=rec, wall=wall, logs="errors")
        pipe.offer_record(record("app", 17, "first"))
        pipe.export_once()
        signal = pipe.signal
        assert sb.diagnostics()["logs_failed_exports"] == 1
        for i in range(case.get("then_records_within_pause", 0)):
            clock.t += 1
            pipe.offer_record(record("app", 17, "during %d" % i))
        if "paused" in want:
            assert pipe.pending["paused"] == want["paused"]
            assert _logs.STATS.snapshot()["logs_dropped"]["paused"] == want["paused"]
    if "paused_for_ms" in want:
        assert signal.pause_until_ms - 1000 == want["paused_for_ms"]
    if case.get("advance_ms"):
        clock.t += case["advance_ms"]
    assert signal.current() == want["state"]
    if "warnings" in want:
        assert sdk_warnings() == want["warnings"]
    if want.get("traces_affected") is False:
        assert _export.snapshot()["failed_exports"] == 0


def _metrics_refusal(case, clock, wall):
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

    rec = Recorder(lambda *a: _response(case))
    exp = _metrics.make_exporter("https://gw.example.com/v1/metrics", {"Authorization": "Bearer k"}, 1.0, post=rec, now_ms=clock, wall=wall)
    mp = MeterProvider(metric_readers=[PeriodicExportingMetricReader(exp, export_interval_millis=3_600_000)], shutdown_on_exit=False)
    mp.get_meter("t").create_counter("c").add(1)
    mp.force_flush()
    assert _metrics.STATS.snapshot()["metrics_failed_exports"] == 1
    mp.force_flush()  # refused: nothing more is sent
    assert len(rec.calls) == 1
    mp.shutdown()
    return exp.signal


def test_refusal_resume_sends_again():
    clock = Clock(0)
    answers = [_http.Response(status=429, body={"error": C.LOGS_QUOTA_CODE}, headers={"retry-after": "60"}, raw=json.dumps({"error": C.LOGS_QUOTA_CODE}).encode())]
    rec = Recorder(lambda *a: answers.pop(0) if answers else _http.Response(status=200))
    pipe = make_pipe(clock, post=rec, logs="errors")
    pipe.offer_record(record("app", 17, "a"))
    pipe.export_once()
    assert pipe.signal.current() == C.STATE_PAUSED
    clock.t = 60000
    pipe.offer_record(record("app", 17, "b"))
    pipe.export_once()
    assert len(rec.calls) == 2 and pipe.signal.current() == C.STATE_ON
    assert _logs.STATS.snapshot()["logs_exported"] == 1


def test_plan_refusal_is_noted_and_keeps_state():
    body = {"error": "plan_required", "message": "no logs on this plan", "upgrade_url": "https://x/billing"}
    rec = Recorder(lambda *a: _http.Response(status=403, body=body, raw=json.dumps(body).encode()))
    pipe = make_pipe(post=rec, logs="errors")
    pipe.offer_record(record("app", 17, "a"))
    pipe.export_once()
    snap = sb.diagnostics()
    assert snap["plan_refusal"]["code"] == "plan_required"
    assert pipe.signal.current() == C.STATE_ON
    assert snap["logs_failed_exports"] == 1


@pytest.mark.parametrize("case", _ids("serverless"))
def test_serverless(case):
    assert list(C.SERVERLESS_MARKERS) == _section("serverless")["env_markers"]
    o = C.resolve_options(case["env"], **case["args"])
    logs, metrics, notes = C.start_states(o, C.Runtime(online=True, serverless=C.serverless(case["env"]), addon=True, python_ok=True))
    want = case["want"]
    if "metrics_state" in want:
        assert metrics == want["metrics_state"]
    if "logs_state" in want:
        assert logs == want["logs_state"]
    if "notes" in want:
        assert len(notes) == want["notes"]


@pytest.mark.parametrize("case", _ids("addon"))
def test_addon(case, stub, monkeypatch, sdk_warnings):
    row = _section("addon")["rows"]["python"]
    assert (row["package"], row["install"], row["needed_for"]) == (C.ADDON_PACKAGE, C.ADDON_INSTALL, ["metrics"])
    assert tuple(int(x) for x in row["min_python_for_metrics"].split(".")) == C.MIN_PYTHON_FOR_METRICS
    monkeypatch.setattr(_metrics, "addon_available", lambda: case["addon_installed"])
    # The add-on rule on its own: on Python 3.9 runtime metrics are unavailable
    # whatever is installed (test_metrics_need_python_3_10).
    monkeypatch.setattr(_metrics, "python_ok", lambda: True)
    _online(stub, **case["args"])  # never raises
    _apm.wait_whoami()
    want = case["want"]
    states = sb.diagnostics()["collectors"]
    for k in ("logs", "metrics"):
        if k + "_state" in want:
            assert states[k] == want[k + "_state"]
    if "notes_containing_install" in want:
        n = sdk_warnings(logging.WARNING, row["install"]) + sdk_warnings(logging.INFO, row["install"])
        assert n == want["notes_containing_install"]


def test_metrics_need_python_3_10():
    o = C.resolve_options({}, metrics="runtime")
    _, metrics, notes = C.start_states(o, C.Runtime(online=True, addon=True, python_ok=False))
    assert metrics == C.STATE_UNAVAILABLE and len(notes) == 1


# --- runtime metrics ------------------------------------------------------------------------


def test_runtime_metrics_emits_match_the_instrument_config():
    emits = _section("runtime_metrics")["emits"]["python"]
    assert [e["metric"] for e in emits] == list(_metrics.EMITTED)
    series = {s["name"] for s in _section("runtime_metrics")["series"]}
    assert all(set(e["series"]) <= series for e in emits)
    assert sorted(C.FORBIDDEN_RESOURCE_ATTRIBUTES) == sorted(_section("runtime_metrics")["forbidden_resource_attributes"])
    assert C.INSTANCE_ATTRIBUTE == _section("runtime_metrics")["instance_attribute"]


def test_runtime_metrics_export():
    if not (_metrics.addon_available() and _metrics.python_ok()):
        pytest.skip('the apm add-on is not installed (pip install "superbased-sdk[apm]", Python 3.10+)')
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
    from opentelemetry.proto.metrics.v1.metrics_pb2 import AggregationTemporality

    s = _section("runtime_metrics")
    rec = Recorder()
    o = C.resolve_options({"OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE": "delta"}, metrics="runtime")
    rt = _metrics.Runtime(
        o,
        url="https://gw.example.com/v1/metrics",
        headers={"Authorization": "Bearer k"},
        resource={"service.name": "checkout", "process.command_line": "python app.py --token=x"},
        post=rec,
    )
    try:
        assert rt.flush(5.0)
    finally:
        rt.shutdown(2.0)
    assert rec.calls and rec.calls[0][0] == "https://gw.example.com/v1/metrics"
    req = ExportMetricsServiceRequest()
    req.ParseFromString(gzip.decompress(rec.calls[0][1]))
    rm = req.resource_metrics[0]
    res = {kv.key: kv.value.string_value for kv in rm.resource.attributes}
    assert res.get("service.instance.id") and not set(res) & set(s["forbidden_resource_attributes"])
    got = {m.name: m for sm in rm.scope_metrics for m in sm.metrics}
    units = {x["name"]: x["unit"] for x in s["series"]}
    for e in s["emits"]["python"]:
        if sys.platform not in e.get("platforms", [sys.platform]):
            continue
        m = got.pop(e["metric"])
        # The contract lists every unit a row accepts (accepts_units, e.g.
        # the upstream instrumentor's empty unit on the two process counts).
        accepts = e.get("accepts_units", [e["unit"]])
        assert e["unit"] in accepts and m.unit in accepts, (e["metric"], m.unit, accepts)
        kind = m.WhichOneof("data")
        assert kind == e["instrument"], (e["metric"], kind)
        points = list(getattr(m, kind).data_points)
        assert points
        if kind == "sum":
            assert m.sum.aggregation_temporality == AggregationTemporality.AGGREGATION_TEMPORALITY_CUMULATIVE
        for key, val in e["attributes"].items():
            assert any(any(kv.key == key and (kv.value.string_value == val or str(kv.value.int_value) == val) for kv in p.attributes) for p in points), (
                e["metric"],
                key,
            )
    assert got == {}, "metrics outside the contract: %s" % sorted(got)


# --- diagnostics ------------------------------------------------------------------------------


def test_diagnostics_keys(stub):
    s = _section("diagnostics")
    d = sb.diagnostics()
    for k in s["keys"]:
        assert k in d, k
    assert sorted(d["logs_dropped"]) == sorted(s["logs_dropped_keys"])
    assert set(d["collectors"]) == {"logs", "exceptions", "metrics"}
    assert set(d["collectors"].values()) <= set(s["states"])
    assert list(C.STATES) == s["states"]
    assert (d["logs_exported"], d["logs_failed_exports"], d["metrics_exports"], d["metrics_failed_exports"]) == (0, 0, 0, 0)
    assert all(v == 0 for v in d["logs_dropped"].values())
    _online(stub, logs="errors")
    d = sb.diagnostics()
    assert (d["logs"], d["logs_source"], d["log_floor"], d["collectors"]["logs"]) == ("errors", "argument", 17, "on")
