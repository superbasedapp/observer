"""Logs, uncaught exceptions and runtime metrics through init(): the HTTP
export, the app's own logging setup, refusals on the wire, fork and process
exit. The contract's cases are in test_collector_cases.py."""

import gzip
import logging
import os
import subprocess
import sys
import textwrap
import time

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import superbased_sdk as sb
from superbased_sdk import _apm, _collectors as C, _logs, _metrics

KEY = "ik_1.secret"


def online(stub, mem=None, **kw):
    stub.route("GET", "/v1/sdk/whoami", kw.pop("whoami", {"app": {"can_send_logs": True, "can_send_metrics": True}}))
    sb.init(exporter=mem or InMemorySpanExporter(), destination="online", org_url=stub.url, api_key=KEY, **kw)
    _apm.wait_whoami()


def log_records(stub):
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

    out = []
    for r in stub.requests:
        if r["path"] == "/v1/logs":
            req = ExportLogsServiceRequest()
            req.ParseFromString(gzip.decompress(r["raw"]))
            for rl in req.resource_logs:
                for sl in rl.scope_logs:
                    out += [(sl.scope.name, lr, {kv.key: kv.value for kv in rl.resource.attributes}) for lr in sl.log_records]
    return out


def bodies(stub, scope=None):
    return [lr.body.string_value for s, lr, _ in log_records(stub) if scope is None or s == scope]


def test_export_over_http(stub):
    online(stub, logs="errors")
    logging.getLogger("billing").error("charge failed for %s", "o-1")
    assert sb.flush(2.0)
    r = stub.last("/v1/logs")
    assert r["headers"]["Content-Type"] == "application/x-protobuf"
    assert r["headers"]["Content-Encoding"] == "gzip"
    assert r["headers"]["Authorization"] == "Bearer " + KEY
    [(scope, lr, res)] = log_records(stub)
    assert (scope, lr.severity_number, lr.severity_text, lr.body.string_value) == ("billing", 17, "ERROR", "charge failed for o-1")
    assert res["service.instance.id"].string_value
    assert {"code.function.name", "code.file.path", "code.line.number"} <= {kv.key for kv in lr.attributes}
    assert sb.diagnostics()["logs_exported"] == 1


def test_the_worker_exports_without_flush(stub, monkeypatch):
    monkeypatch.setattr(_logs, "SCHEDULE_DELAY_S", 0.05)
    online(stub, logs="errors")
    logging.getLogger("app").error("by the worker")
    deadline = time.monotonic() + 3
    while not bodies(stub) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert bodies(stub) == ["by the worker"]


def test_trace_mode_puts_the_span_ids_on_the_record(stub):
    mem = InMemorySpanExporter()
    online(stub, mem, logs="trace")
    lg = logging.getLogger("app")
    lg.setLevel(logging.INFO)  # the root logger passes WARNING and above by default
    with sb.span("llm"):
        lg.info("inside")
        try:
            raise ValueError("card declined")
        except ValueError:
            lg.exception("charge failed")
    lg.info("outside")
    sb.flush(2.0)
    span = mem.get_finished_spans()[0]
    recs = [lr for _, lr, _ in log_records(stub)]
    assert [lr.body.string_value for lr in recs] == ["inside", "charge failed"]
    for lr in recs:
        assert lr.trace_id == span.context.trace_id.to_bytes(16, "big")
        assert lr.span_id == span.context.span_id.to_bytes(8, "big")
    exc = {kv.key: kv.value.string_value for kv in recs[1].attributes}
    assert exc["exception.type"] == "ValueError" and exc["exception.message"] == "card declined"
    assert 'raise ValueError("card declined")' in exc["exception.stacktrace"]


def test_capture_content_off_and_mask_apply_to_logs(stub):
    online(stub, logs="errors", capture_content=False)
    try:
        raise ValueError("card 4242 declined")
    except ValueError:
        logging.getLogger("app").exception("card %s", "4242")
    sb.flush(2.0)
    [(_, lr, _)] = log_records(stub)
    attrs = {kv.key for kv in lr.attributes}
    assert not lr.HasField("body") and "exception.message" not in attrs and {"exception.type", "exception.stacktrace"} <= attrs
    stack = {kv.key: kv.value.string_value for kv in lr.attributes}["exception.stacktrace"]
    assert "4242" not in stack and 'File "' in stack and stack.endswith("\nValueError\n")  # no message, no source line
    sb.shutdown(1.0)
    stub.requests.clear()
    online(stub, logs="errors", mask=lambda v, k: v.replace("4242", "****") if isinstance(v, str) else v)
    logging.getLogger("app").error("card %s", "4242")
    sb.flush(2.0)
    assert bodies(stub) == ["card ****"]


def test_mask_runs_on_the_message_free_stack(stub):
    seen = {}

    def mask(value, key):
        seen[key] = value
        return value.replace("charge", "CHARGE") if key == "exception.stacktrace" else value

    online(stub, logs="errors", capture_content=False, mask=mask)
    try:
        raise ValueError("card SENTINEL-4242 declined")
    except ValueError:
        logging.getLogger("app").exception("failed")
    sb.flush(2.0)
    [(_, lr, _)] = log_records(stub)
    stack = {kv.key: kv.value.string_value for kv in lr.attributes}["exception.stacktrace"]
    assert "SENTINEL-4242" not in seen["exception.stacktrace"]  # the hook never sees the message
    assert "SENTINEL-4242" not in stack and "test_mask_runs_on_the_message_free_stack" in stack


def test_local_destination_sends_nothing(stub, monkeypatch):
    calls = []
    monkeypatch.setattr(_logs, "_post", lambda *a: calls.append(a))
    sb.init(exporter=InMemorySpanExporter(), destination="local", logs="errors", metrics="runtime")
    assert sb.diagnostics()["collectors"] == {"logs": "not_online", "exceptions": "not_online", "metrics": "not_online"}
    assert logging.Logger.callHandlers is not _logs._call_handlers
    assert not _logs.hooks_installed()
    logging.getLogger("app").error("x")
    sb.flush(1.0)
    assert calls == []


def test_off_installs_nothing(stub):
    online(stub)
    assert sb.diagnostics()["collectors"] == {"logs": "off", "exceptions": "off", "metrics": "off"}
    assert logging.Logger.callHandlers is not _logs._call_handlers
    assert not _logs.hooks_installed()
    assert "/v1/sdk/whoami" not in stub.paths()


def test_init_twice_keeps_one_handler_and_one_pipeline(stub):
    online(stub, logs="errors")
    first = _logs.active()
    online(stub, logs="errors")
    assert _logs.active() is first
    online(stub, logs="all")
    assert _logs.active() is not first and _logs.active().opts.logs == "all"
    assert logging.Logger.callHandlers is _logs._call_handlers  # wrapped once
    logging.getLogger("app").error("once")
    assert sb.flush(2.0)
    assert bodies(stub) == ["once"]


def test_shutdown_takes_the_handler_off_and_init_puts_it_back(stub):
    online(stub, logs="errors")
    sb.shutdown(1.0)
    assert logging.Logger.callHandlers is not _logs._call_handlers
    assert sb.diagnostics()["collectors"]["logs"] == "off"
    online(stub, logs="errors")
    assert logging.Logger.callHandlers is _logs._call_handlers


# --- the app's own logging setup ---------------------------------------------------------


def test_the_apps_logging_setup_is_the_same_with_logs_on(stub, monkeypatch, capsys):
    # The root logger's handlers stay the app's alone, so the set-up an app or
    # library does when there are none (hasHandlers(), basicConfig, the first
    # module-level logging call) runs as it would without the SDK, and the SDK
    # still reads the record.
    monkeypatch.setattr(logging.root, "handlers", [])
    online(stub, logs="errors")
    assert not logging.getLogger().hasHandlers()
    logging.error("first")  # configures the root logger when it has no handler
    assert [type(h) for h in logging.root.handlers] == [logging.StreamHandler]
    assert "ERROR:root:first" in capsys.readouterr().err
    assert sb.flush(2.0)
    assert bodies(stub) == ["first"]


def test_last_resort_still_prints_when_the_app_has_no_handler(stub, monkeypatch, capsys):
    online(stub, logs="errors")
    monkeypatch.setattr(logging.root, "handlers", [])
    logging.getLogger("app").warning("still on stderr")
    logging.getLogger("app").info("below the last resort")
    out = capsys.readouterr().err
    assert out.count("still on stderr") == 1 and "below the last resort" not in out
    sb.flush(1.0)


def test_capture_survives_the_app_replacing_the_root_handlers(stub, monkeypatch):
    online(stub, logs="errors")
    monkeypatch.setattr(logging.root, "handlers", [logging.NullHandler()])
    monkeypatch.setattr(logging.Logger, "callHandlers", _logs._ORIG_CALL_HANDLERS)  # something put the original back
    _logs._reattach_tick()  # the worker runs this every few seconds
    logging.getLogger("app").error("still read")
    assert sb.flush(2.0)
    assert bodies(stub) == ["still read"]


# --- refusals on the wire --------------------------------------------------------------------


def test_whoami_refusal_turns_logs_off(stub, caplog):
    caplog.set_level(logging.WARNING, logger="superbased_sdk")
    online(stub, logs="errors", whoami={"app": {"can_send_logs": False}})
    assert sb.diagnostics()["collectors"]["logs"] == "signal_refused"
    logging.getLogger("app").error("not sent")
    sb.flush(1.0)
    assert "/v1/logs" not in stub.paths()
    assert len([r for r in caplog.records if "logs are off" in r.getMessage()]) == 1


def test_403_refuses_logs_and_traces_keep_flowing(stub):
    stub.route("POST", "/v1/logs", {"error": "forbidden"}, status=403)
    mem = InMemorySpanExporter()
    online(stub, mem, logs="errors")
    logging.getLogger("app").error("refused")
    sb.flush(1.0)
    assert sb.diagnostics()["collectors"]["logs"] == "signal_refused"
    logging.getLogger("app").error("never sent")
    with sb.span("still traced"):
        pass
    sb.flush(1.0)
    assert stub.paths("POST").count("/v1/logs") == 1
    assert [s.name for s in mem.get_finished_spans()] == ["still traced"]


def test_quota_429_pauses_logs(stub):
    stub.route("POST", "/v1/logs", {"error": C.LOGS_QUOTA_CODE}, status=429, headers={"Retry-After": "3600"})
    online(stub, logs="errors")
    logging.getLogger("app").error("over the share")
    sb.flush(1.0)
    d = sb.diagnostics()
    assert d["collectors"]["logs"] == "paused" and d["logs_failed_exports"] == 1
    logging.getLogger("app").error("during the pause")
    assert sb.diagnostics()["logs_dropped"]["paused"] == 1


def test_no_redirect_is_followed(stub, stub2):
    stub.route("POST", "/v1/logs", b"", status=307, headers={"Location": stub2.url + "/v1/logs"})
    online(stub, logs="errors")
    logging.getLogger("app").error("x")
    sb.flush(1.0)
    assert stub2.requests == []
    assert sb.diagnostics()["logs_failed_exports"] == 1


# --- metrics -------------------------------------------------------------------------------------


def test_metrics_over_http(stub):
    if not (_metrics.addon_available() and _metrics.python_ok()):
        pytest.skip('the apm add-on is not installed (pip install "superbased-sdk[apm]", Python 3.10+)')
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest

    online(stub, metrics="runtime", metrics_interval=600)
    assert sb.diagnostics()["collectors"]["metrics"] == "on"
    assert sb.flush(5.0)
    r = stub.last("/v1/metrics")
    assert r["headers"]["Authorization"] == "Bearer " + KEY
    req = ExportMetricsServiceRequest()
    req.ParseFromString(gzip.decompress(r["raw"]))
    names = {m.name for rm in req.resource_metrics for sm in rm.scope_metrics for m in sm.metrics}
    assert names <= set(_metrics.EMITTED) and "process.cpu.time" in names
    assert sb.diagnostics()["metrics_exports"] >= 1


def test_metrics_addon_missing_is_a_note_not_an_error(stub, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="superbased_sdk")
    monkeypatch.setattr(_metrics, "addon_available", lambda: False)
    # A Python older than 3.10 is "unavailable" before the add-on is asked
    # about (collector-cases rule order); this test is about the add-on.
    monkeypatch.setattr(_metrics, "python_ok", lambda: True)
    online(stub, metrics="runtime")
    assert sb.diagnostics()["collectors"]["metrics"] == "addon_missing"
    assert len([r for r in caplog.records if C.ADDON_INSTALL in r.getMessage()]) == 1


def test_metrics_from_env_stay_off_on_lambda(stub, monkeypatch):
    monkeypatch.setenv("SUPERBASED_METRICS", "runtime")
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "checkout")
    online(stub)
    assert sb.diagnostics()["collectors"]["metrics"] == "serverless_off"


def test_the_core_does_not_import_the_addon():
    # psutil is not checked: opentelemetry-sdk's resources module imports it
    # by itself when it is installed.
    code = "import sys, superbased_sdk; superbased_sdk.diagnostics(); print('opentelemetry.instrumentation.system_metrics' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=_child_env(), timeout=60)
    assert out.stdout.split() == ["False"], out.stderr


# --- fork and process exit -----------------------------------------------------------------------


def test_fork_resource_rule():
    parent = {"service.name": "chat", "service.instance.id": "p"}
    # The tracer provider gives the child a new id: logs and metrics take it.
    assert C.fork_resource(parent, "t", "n")["service.instance.id"] == "t"
    # It does not (an older OpenTelemetry), or still holds the parent's: a new one.
    assert C.fork_resource(parent, "p", "n")["service.instance.id"] == "n"
    assert C.fork_resource(parent, None, "n") == {"service.name": "chat", "service.instance.id": "n"}


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this platform")
@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
def test_fork_gives_the_child_a_fresh_queue_and_instance(stub):
    online(stub, logs="errors")
    pipe = _logs.active()
    parent_id = pipe.resource["service.instance.id"]
    logging.getLogger("app").error("queued in the parent")
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # the child
        try:
            child_id = pipe.resource["service.instance.id"]
            trace_id = sb._PROVIDER.resource.attributes.get("service.instance.id")
            # An OpenTelemetry release without the instance-id detector (the
            # newest one Python 3.9 gets) gives the provider no id at all.
            no_detector = trace_id is None and _logs.process_instance_id() is None
            ok = len(pipe._queue) == 0 and child_id != parent_id and (no_detector or trace_id in (parent_id, child_id))
            os.write(w, (b"1" if ok else b"0") + repr((len(pipe._queue), parent_id, child_id, trace_id)).encode())
        finally:
            os._exit(0)
    os.close(w)
    got = os.read(r, 4096)
    os.close(r)
    os.waitpid(pid, 0)
    assert got[:1] == b"1", got
    assert len(pipe._queue) == 1 and pipe.resource["service.instance.id"] == parent_id


def _child_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SUPERBASED_", "OTEL_"))}
    env.update({"SUPERBASED_DISCOVER": "0", "SUPERBASED_INSTRUMENT": "off", "SUPERBASED_FIRST_TRACE_LINK": "0"})
    env["PYTHONPATH"] = os.pathsep.join([os.path.join(os.path.dirname(__file__), "..")] + sys.path)
    env.update(extra)
    return env


def _child(stub, body, init=""):
    stub.route("GET", "/v1/sdk/whoami", {})
    code = textwrap.dedent(
        """
        import logging, superbased_sdk as sb
        sb.init(destination="online", org_url=%r, api_key=%r, logs="errors"%s)
        """
        % (stub.url, KEY, init)
    ) + textwrap.dedent(body)
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=_child_env(), timeout=60)


def test_records_leave_at_exit(stub):
    out = _child(stub, 'logging.getLogger("app").error("said just before exit")\n')
    assert out.returncode == 0, out.stderr
    assert bodies(stub) == ["said just before exit"]


def test_an_uncaught_exception_is_sent_and_the_crash_is_unchanged(stub):
    out = _child(stub, 'raise ValueError("card declined")\n')
    assert out.returncode == 1
    assert "ValueError: card declined" in out.stderr  # the runtime's own hook still printed it
    [(scope, lr, _)] = log_records(stub)
    assert (scope, lr.severity_number, lr.severity_text, lr.body.string_value) == ("superbased.uncaught", 21, "FATAL", "ValueError: card declined")


def test_an_uncaught_exception_with_content_off_carries_no_message(stub):
    out = _child(stub, 'raise ValueError("card SENTINEL-4242 declined")\n', init=", capture_content=False")
    assert out.returncode == 1
    assert "SENTINEL-4242" in out.stderr  # the runtime's own hook is untouched
    [(scope, lr, _)] = log_records(stub)
    attrs = {kv.key: kv.value.string_value for kv in lr.attributes}
    assert scope == "superbased.uncaught" and not lr.HasField("body")
    assert attrs["exception.type"] == "ValueError" and "exception.message" not in attrs
    assert all("SENTINEL-4242" not in v for v in attrs.values()), attrs
    assert 'File "<string>"' in attrs["exception.stacktrace"]


def test_a_thread_crash_is_sent_as_error(stub):
    out = _child(
        stub,
        """
        import threading
        t = threading.Thread(target=lambda: 1 / 0)
        t.start(); t.join()
        """,
    )
    assert out.returncode == 0, out.stderr
    assert "ZeroDivisionError" in out.stderr
    recs = [(s, lr) for s, lr, _ in log_records(stub)]
    assert [(s, lr.severity_number, lr.body.string_value) for s, lr in recs] == [("superbased.uncaught", 17, "ZeroDivisionError: division by zero")]
