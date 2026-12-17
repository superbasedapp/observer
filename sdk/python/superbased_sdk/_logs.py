"""Logs and uncaught exceptions: the runtime.

One ``Pipeline`` per ``init()`` with logs on and an online leg. The SDK's
handler sees each record that reaches the root ``logging`` logger, without
being one of the root's handlers (so the app's own logging setup is unchanged),
and hands it the record; ``sys.excepthook`` and
``threading.excepthook`` hand it uncaught exceptions. It applies the rules in
``_collectors`` in the contract's order (self-loop guard, mode and floor,
pause, duplicate, rate cap, shaping), keeps the record in a bounded queue,
and a worker thread exports batches as OTLP/HTTP protobuf to the gateway's
logs URL with the trace export's credential. Nothing here raises into the
app: a failure is counted and shown by ``diagnostics()``.
"""

from __future__ import annotations

import gzip
import logging
import os
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Tuple

from . import _collectors as C
from . import _export, _http, _pipeline, _planrefusal

LOG = logging.getLogger("superbased_sdk")

UNCAUGHT_SCOPE = "superbased.uncaught"
MAX_QUEUE_SIZE = 2048
MAX_EXPORT_BATCH = 512
SCHEDULE_DELAY_S = 5.0

try:  # the key OpenTelemetry's export paths set while they export
    from opentelemetry.context import _SUPPRESS_INSTRUMENTATION_KEY as _SUPPRESS_KEY
except ImportError:  # pragma: no cover - older or newer API
    _SUPPRESS_KEY = "suppress_instrumentation"


class _Stats:
    """Process-wide logs counters (diagnostics); one lock."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.exported = 0
        self.failed_exports = 0
        self.dropped: Dict[str, int] = {k: 0 for k in C.DROP_KEYS}

    def drop(self, reason: str, n: int = 1) -> None:
        with self.lock:
            self.dropped[reason] += n

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "logs_exported": self.exported,
                "logs_dropped": dict(self.dropped),
                "logs_failed_exports": self.failed_exports,
            }


STATS = _Stats()


class Item:
    """One record ready to encode."""

    __slots__ = ("scope", "time_ns", "observed_ns", "severity", "severity_text", "body", "attrs", "trace_id", "span_id", "flags")

    def __init__(
        self,
        scope: str,
        time_ns: int,
        severity: int,
        severity_text: str,
        body: Optional[str],
        attrs: Mapping[str, Any],
        trace_id: int = 0,
        span_id: int = 0,
        flags: int = 0,
    ) -> None:
        self.scope = scope
        self.time_ns = time_ns
        self.observed_ns = time.time_ns()
        self.severity = severity
        self.severity_text = severity_text
        self.body = body
        self.attrs = dict(attrs)
        self.trace_id = trace_id
        self.span_id = span_id
        self.flags = flags


def span_state() -> Tuple[str, int, int, int]:
    """(selection span state, trace id, span id, trace flags) of the active span."""
    try:
        from opentelemetry import trace

        sc = trace.get_current_span().get_span_context()
    except Exception:  # noqa: BLE001
        return C.SPAN_NONE, 0, 0, 0
    if not sc.is_valid:
        return C.SPAN_NONE, 0, 0, 0
    sampled = bool(sc.trace_flags.sampled)
    return (C.SPAN_SAMPLED if sampled else C.SPAN_UNSAMPLED), sc.trace_id, sc.span_id, int(sc.trace_flags)


# Threads that export for the SDK (the logs worker, the metrics reader):
# anything they log is the SDK's own.
_EXPORT_THREADS: "set[int]" = set()


def in_export_context() -> bool:
    """Whether this record is made while the SDK, or an OpenTelemetry
    exporter, exports (self-loop guard rule 2)."""
    if getattr(_export._tls, "inside", False) or threading.get_ident() in _EXPORT_THREADS:
        return True
    try:
        from opentelemetry import context

        return bool(context.get_value(_SUPPRESS_KEY))
    except Exception:  # noqa: BLE001
        return False


def _any_value(v: Any) -> Any:
    from opentelemetry.proto.common.v1.common_pb2 import AnyValue

    if isinstance(v, bool):
        return AnyValue(bool_value=v)
    if isinstance(v, int):
        return AnyValue(int_value=v)
    if isinstance(v, float):
        return AnyValue(double_value=v)
    return AnyValue(string_value=v if isinstance(v, str) else str(v))


def _key_values(attrs: Mapping[str, Any]) -> List[Any]:
    from opentelemetry.proto.common.v1.common_pb2 import KeyValue

    return [KeyValue(key=k, value=_any_value(v)) for k, v in attrs.items() if v is not None]


def encode(items: List[Item], resource: Mapping[str, Any]) -> bytes:
    """An OTLP ExportLogsServiceRequest: one resource, one scope per scope name."""
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
    from opentelemetry.proto.common.v1.common_pb2 import AnyValue, InstrumentationScope
    from opentelemetry.proto.logs.v1.logs_pb2 import LogRecord, ResourceLogs, ScopeLogs
    from opentelemetry.proto.resource.v1.resource_pb2 import Resource

    scopes: Dict[str, List[Any]] = {}
    for it in items:
        rec = LogRecord(
            time_unix_nano=it.time_ns,
            observed_time_unix_nano=it.observed_ns,
            severity_number=it.severity,  # type: ignore[arg-type]
            severity_text=it.severity_text,
            attributes=_key_values(it.attrs),
            flags=it.flags,
        )
        if it.body is not None:
            rec.body.CopyFrom(AnyValue(string_value=it.body))
        if it.trace_id:
            rec.trace_id = it.trace_id.to_bytes(16, "big")
            rec.span_id = it.span_id.to_bytes(8, "big")
        scopes.setdefault(it.scope, []).append(rec)
    req = ExportLogsServiceRequest(
        resource_logs=[
            ResourceLogs(
                resource=Resource(attributes=_key_values(resource)),
                scope_logs=[ScopeLogs(scope=InstrumentationScope(name=name), log_records=recs) for name, recs in scopes.items()],
            )
        ]
    )
    return bytes(req.SerializeToString())


PostFn = Callable[[str, bytes, Mapping[str, str], float], "_http.Response"]


def _post(url: str, data: bytes, headers: Mapping[str, str], timeout: float) -> "_http.Response":
    return _http.post_bytes(url, data, headers=headers, timeout=timeout)


class Signal:
    """The refusal handling a logs or metrics exporter shares: a 403 refuses
    the signal for the life of the process, the logs quota pauses logs, a
    plan refusal is noted as for traces. ``answer`` returns what the answer
    meant (``_collectors.ANSWER_*``)."""

    def __init__(self, signal: str, *, now_ms: Callable[[], int], wall: Callable[[], datetime]) -> None:
        self.signal = signal
        self.state = C.STATE_ON
        self.pause_until_ms = 0
        self._now_ms = now_ms
        self._wall = wall
        self._warned_refused = False

    def paused(self, now_ms: int) -> bool:
        if self.state == C.STATE_PAUSED:
            if now_ms < self.pause_until_ms:
                return True
            self.state = C.STATE_ON
        return False

    def current(self) -> str:
        self.paused(self._now_ms())
        return self.state

    def refuse(self, reason: str) -> bool:
        """Refuse the signal; True when this call changed the state (one warning)."""
        if self.state == C.STATE_SIGNAL_REFUSED:
            return False
        self.state = C.STATE_SIGNAL_REFUSED
        if not self._warned_refused:
            self._warned_refused = True
            LOG.warning("superbased_sdk: %s are off: %s", self.signal, reason)
        return True

    def answer(self, resp: "_http.Response") -> str:
        status = resp.status
        body = resp.raw if resp.raw else resp.body
        kind = C.classify_answer(self.signal, status, body, resp.headers)
        if kind == C.ANSWER_PLAN:
            refusal = _planrefusal.parse_plan_refusal(status, body, resp.headers)
            if refusal is not None:
                _planrefusal.note(refusal, log_as=("log export" if self.signal == C.SIGNAL_LOGS else "metric export"))
        elif kind == C.ANSWER_REFUSED:
            self.refuse(f"the gateway refused the {self.signal} export (HTTP 403); check the key's signals and the organization's signal acceptance")
        elif kind == C.ANSWER_PAUSED and self.state != C.STATE_SIGNAL_REFUSED:
            ms = C.pause_ms(resp.headers, body, self._wall())
            self.state = C.STATE_PAUSED
            self.pause_until_ms = self._now_ms() + ms
            until = self._wall().timestamp() + ms / 1000.0
            LOG.warning(
                "superbased_sdk: Logs paused: this organization's logs used their share of its AI Apps allowance; "
                "logs resume at %s (traces keep flowing)",
                datetime.fromtimestamp(until, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
        return kind


def process_instance_id() -> Optional[str]:
    """The ``service.instance.id`` OpenTelemetry's tracer provider holds in
    this process: recent releases keep one per process id and give it to the
    provider again after a fork. None on a release without that detector."""
    try:
        from opentelemetry.sdk.resources import ServiceInstanceIdResourceDetector  # type: ignore[attr-defined,unused-ignore]

        value = ServiceInstanceIdResourceDetector().detect().attributes.get(C.INSTANCE_ATTRIBUTE)
    except Exception:  # noqa: BLE001 - an older release, or a detector that failed
        return None
    return str(value) if value else None


class Pipeline:
    """One logs pipeline (see the module doc). ``now_ms`` (monotonic
    milliseconds), ``wall`` and ``post`` are seams for tests."""

    def __init__(
        self,
        opts: C.CollectorOptions,
        *,
        url: str,
        headers: Mapping[str, str],
        resource: Mapping[str, Any],
        capture_content: bool = True,
        mask: Optional[C.MaskFn] = None,
        export_timeout: float = 5.0,
        shutdown_timeout: float = 2.0,
        now_ms: Optional[Callable[[], int]] = None,
        wall: Optional[Callable[[], datetime]] = None,
        post: Optional[PostFn] = None,
        start_worker: bool = True,
    ) -> None:
        self.opts = opts
        self.url = url
        self.headers = dict(headers)
        self.resource = C.collector_resource(resource, str(uuid.uuid4()))
        self.rules = C.ShapeRules(capture_content=capture_content, log_body_max_chars=opts.log_body_max_chars, log_attributes=opts.log_attributes)
        self.masker = C.Masker(mask, on_error=lambda m: _pipeline.COUNTERS.add("mask_errors", m))
        self.export_timeout = export_timeout
        self.shutdown_timeout = shutdown_timeout
        t0 = time.monotonic()
        self._now_ms = now_ms or (lambda: int((time.monotonic() - t0) * 1000))
        self._wall = wall or (lambda: datetime.now(timezone.utc))
        self._post = post or _post
        self.signal = Signal(C.SIGNAL_LOGS, now_ms=self._now_ms, wall=self._wall)
        self.rate = C.RateCap(opts.log_rate, self._now_ms())
        self.dedup = C.Dedup()
        self.pending: Dict[str, int] = {k: 0 for k in C.SUMMARY_KEYS}
        self.next_tick_ms = self._now_ms() + C.SUMMARY_INTERVAL_MS
        self._start_worker = start_worker
        self._init_threading()
        self.stopped = False
        self.on_tick: Optional[Callable[[], None]] = None  # the root handler's re-attach check

    def _init_threading(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._queue: Deque[Item] = deque()
        self._export_lock = threading.Lock()
        self._worker: Optional[threading.Thread] = None
        self._flush_asked = False

    def after_fork(self) -> None:
        """In a forked child: a fresh queue, locks and worker (started on the
        next record), and a new instance id; records the parent queued stay
        the parent's."""
        self._init_threading()
        self.resource = C.fork_resource(self.resource, process_instance_id(), str(uuid.uuid4()))

    # --- the rules ----------------------------------------------------------------

    def _count(self, reason: str) -> None:
        """A drop, under self._cond."""
        self.pending[reason] = self.pending.get(reason, 0) + 1
        STATS.drop(reason)

    def admit(
        self,
        scope: str,
        severity: int,
        template: Any,
        *,
        token: bool = True,
        now_ms: Optional[int] = None,
        span: str = C.SPAN_NONE,
        trace_id: int = 0,
    ) -> bool:
        """The volume rules for one selected record, in order: pause,
        duplicate (per trace inside a sampled span, ``C.dedup_key``), rate
        cap (``token`` False: an uncaught exception takes no token; below
        ERROR the reserve is out of reach). True
        when it may be queued; a drop is counted."""
        now = self._now_ms() if now_ms is None else now_ms
        with self._cond:
            if self.signal.state not in (C.STATE_ON, C.STATE_PAUSED):
                return False
            if self.signal.paused(now):
                self._count(C.PAUSED)
                return False
            if self.dedup.duplicate(C.dedup_key(scope, severity, template, span, trace_id), now):
                self._count(C.DUPLICATE)
                return False
            if token and not self.rate.take(now, severity):
                self._count(C.RATE_CAP)
                return False
        return True

    def offer_record(self, record: logging.LogRecord) -> None:
        """A ``logging`` record from the root handler."""
        if self.stopped or self.signal.state == C.STATE_SIGNAL_REFUSED:
            return
        severity = C.severity_of(record.levelno)
        span, trace_id, span_id, flags = span_state()
        if not C.select(self.opts.logs, self.opts.log_floor, severity, span):
            return
        try:
            template: Any = record.msg if isinstance(record.msg, str) else str(record.msg)
        except Exception:  # noqa: BLE001
            template = type(record.msg).__name__
        if not self.admit(record.name, severity, template, span=span, trace_id=trace_id):
            return
        try:
            body: Optional[str] = record.getMessage()
        except Exception:  # noqa: BLE001 - a bad format string keeps the template
            body = str(template)
        raw = C.RawRecord(body=body, code_function=record.funcName or "", code_file=record.pathname or "", code_line=record.lineno or 0)
        exc = record.exc_info
        if exc and exc[0] is not None:
            raw.exc_type, raw.exc_message, raw.exc_stacktrace = C.exception_fields(exc[0], exc[1], exc[2], self.rules.capture_content)
        if self.rules.log_attributes:
            raw.extras = C.record_extras(record)
        body, attrs = C.shape(raw, self.rules, self.masker)
        self._enqueue(
            Item(record.name, int(record.created * 1e9), severity, record.levelname, body, attrs, trace_id, span_id, flags if trace_id else 0)
        )

    def offer_uncaught(self, exc_type: Any, exc: Any, tb: Any, severity: int, severity_text: str) -> None:
        """An uncaught exception: exported whatever the floor, no token taken,
        the duplicate check applied (template: its type)."""
        if self.stopped or self.signal.state == C.STATE_SIGNAL_REFUSED:
            return
        etype, message, stack = C.exception_fields(exc_type, exc, tb, self.rules.capture_content)
        span, trace_id, span_id, flags = span_state()
        if not self.admit(UNCAUGHT_SCOPE, severity, etype, token=False, span=span, trace_id=trace_id):
            return
        fn, path, line = C.innermost_frame(tb)
        raw = C.RawRecord(
            body=f"{etype}: {message}",
            exc_type=etype,
            exc_message=message,
            exc_stacktrace=stack,
            code_function=fn,
            code_file=path,
            code_line=line,
        )
        body, attrs = C.shape(raw, self.rules, self.masker)
        self._enqueue(Item(UNCAUGHT_SCOPE, time.time_ns(), severity, severity_text, body, attrs, trace_id, span_id, flags if trace_id else 0))

    def _enqueue(self, item: Item) -> None:
        with self._cond:
            if len(self._queue) >= MAX_QUEUE_SIZE:
                self._count(C.QUEUE_FULL)
                return
            self._queue.append(item)
            if len(self._queue) >= MAX_EXPORT_BATCH:
                self._cond.notify()
        self._ensure_worker()

    # --- the drop summary --------------------------------------------------------

    def summary_due(self, now_ms: Optional[int] = None, *, final: bool = False) -> Optional[Item]:
        """The drop summary when a tick passed (or ``final``) and drops are
        pending; held while logs are paused or refused. Resets the counts."""
        now = self._now_ms() if now_ms is None else now_ms
        with self._cond:
            ticked = now >= self.next_tick_ms
            while now >= self.next_tick_ms:
                self.next_tick_ms += C.SUMMARY_INTERVAL_MS
            if not (ticked or final) or C.summary_total(self.pending) == 0:
                return None
            if self.signal.paused(now) or self.signal.state == C.STATE_SIGNAL_REFUSED:
                return None
            counts = dict(self.pending)
            self.pending = {k: 0 for k in C.SUMMARY_KEYS}
        body = C.summary_body(counts, self.opts.log_rate)
        return Item(C.SUMMARY_SCOPE, time.time_ns(), C.SUMMARY_SEVERITY, C.SUMMARY_SEVERITY_TEXT, body, C.summary_attributes(counts))

    # --- export ------------------------------------------------------------------

    def _ensure_worker(self) -> None:
        if not self._start_worker or self.stopped:
            return
        w = self._worker
        if w is not None and w.is_alive():
            return
        with self._cond:
            if self._worker is not None and self._worker.is_alive():
                return
            t = threading.Thread(target=self._run, name="superbased-sdk-logs", daemon=True)
            self._worker = t
        try:
            t.start()
        except RuntimeError:  # interpreter shutdown
            pass

    def start(self) -> None:
        self._ensure_worker()

    def _take(self) -> List[Item]:
        with self._cond:
            n = min(MAX_EXPORT_BATCH, len(self._queue))
            return [self._queue.popleft() for _ in range(n)]

    def _run(self) -> None:
        _EXPORT_THREADS.add(threading.get_ident())
        try:
            while not self.stopped:
                with self._cond:
                    if len(self._queue) < MAX_EXPORT_BATCH and not self._flush_asked:
                        self._cond.wait(SCHEDULE_DELAY_S)
                    self._flush_asked = False
                if self.stopped:
                    break
                self.export_once()
                hook = self.on_tick
                if hook is not None:
                    try:
                        hook()
                    except Exception:  # noqa: BLE001
                        pass
        finally:
            _EXPORT_THREADS.discard(threading.get_ident())

    def export_once(self, *, final: bool = False) -> int:
        """Export what is queued (batches of at most 512) plus a due summary.
        Returns how many records are still queued."""
        with self._export_lock:
            summary = self.summary_due(final=final)
            batch = self._take()
            if summary is not None:
                batch.append(summary)
            while batch:
                self._export(batch)
                batch = self._take()
            with self._cond:
                return len(self._queue)

    def _export(self, batch: List[Item]) -> None:
        state = self.signal.current()
        if state != C.STATE_ON:
            # Queued before the pause or the refusal: they cannot be sent.
            if state == C.STATE_PAUSED:
                with self._cond:
                    for _ in batch:
                        self._count(C.PAUSED)
            return
        try:
            data = gzip.compress(encode(batch, self.resource))
        except Exception as exc:  # noqa: BLE001
            self._failed(f"encode: {type(exc).__name__}: {exc}")
            return
        headers = {"Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"}
        headers.update(self.headers)
        prev_inside, prev_quiet = getattr(_export._tls, "inside", False), getattr(_export._tls, "quiet", True)
        _export._tls.inside, _export._tls.quiet = True, True
        try:
            resp = self._post(self.url, data, headers, self.export_timeout)
        except Exception as exc:  # noqa: BLE001
            self._failed(f"{type(exc).__name__}: {exc}")
            return
        finally:
            _export._tls.inside, _export._tls.quiet = prev_inside, prev_quiet
        if self.signal.answer(resp) == C.ANSWER_OK:
            with STATS.lock:
                STATS.exported += len(batch)
            return
        self._failed(resp.error or f"HTTP {resp.status}")
        if self.signal.state == C.STATE_SIGNAL_REFUSED:
            with self._cond:
                self._queue.clear()

    def _failed(self, reason: str) -> None:
        with STATS.lock:
            STATS.failed_exports += 1

    def flush(self, timeout: float) -> bool:
        """Export everything queued now, bounded by ``timeout``. True when the
        queue is empty in time."""
        left = [1]

        def run() -> None:
            left[0] = self.export_once()

        finished = _export._run_bounded(run, timeout)
        return finished and left[0] == 0

    def shutdown(self, timeout: float) -> bool:
        """Export what is queued and one last summary, bounded; then stop."""
        if self.stopped:
            return True
        left = [1]

        def run() -> None:
            left[0] = self.export_once(final=True)

        finished = _export._run_bounded(run, timeout)
        self.stopped = True
        with self._cond:
            self._cond.notify_all()
        return finished and left[0] == 0

    def on_whoami(self, body: Any) -> None:
        reason = C.whoami_refuses(body, C.SIGNAL_LOGS)
        if reason:
            with self._cond:
                self.signal.refuse(reason)
                self._queue.clear()


# --- the root handler ---------------------------------------------------------------


class Handler(logging.Handler):
    """The SDK's handler: it sees each record that reaches the root logger
    (``_call_handlers``) and hands it to the active pipeline. It never
    raises."""

    def __init__(self) -> None:
        super().__init__(logging.NOTSET)
        self._busy = threading.local()

    def handle(self, record: logging.LogRecord) -> bool:  # type: ignore[override,unused-ignore]
        # No handler lock: the pipeline has its own, finer locks.
        if self.filter(record):
            self.emit(record)
            return True
        return False

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(self._busy, "on", False):
            STATS.drop(C.SELF)  # a record made while handling one
            return
        self._busy.on = True
        try:
            pipe = _ACTIVE
            if pipe is not None:
                if C.own_logger(record.name) or in_export_context():
                    STATS.drop(C.SELF)
                else:
                    pipe.offer_record(record)
        except Exception:  # noqa: BLE001 - logging must never fail because of the SDK
            pass
        finally:
            self._busy.on = False

    def handleError(self, record: logging.LogRecord) -> None:
        return None


_ACTIVE: Optional[Pipeline] = None
_HANDLER: Optional[Handler] = None
_ORIG_CALL_HANDLERS: Optional[Callable[..., Any]] = None  # the callHandlers the SDK's wraps
_IN_CHAIN = False  # the SDK's callHandlers is on logging.Logger (on top or wrapped)


def _reaches_root(logger: logging.Logger) -> bool:
    """Whether a record of ``logger`` propagates up to the root logger."""
    c: Any = logger
    while c is not None and c is not logging.root:
        if not c.propagate:
            return False
        c = c.parent
    return c is logging.root


def _call_handlers(self: logging.Logger, record: logging.LogRecord) -> None:
    """``logging.Logger.callHandlers`` with the SDK's handler beside the
    root's handlers: the app's handlers, ``lastResort`` and the root's
    handler list (``hasHandlers()``, ``basicConfig``, the module-level
    ``logging.warning`` set-up) are exactly as without the SDK."""
    orig = _ORIG_CALL_HANDLERS
    if orig is not None:
        orig(self, record)
    h = _HANDLER
    if h is None or _ACTIVE is None:
        return
    try:
        if record.levelno >= h.level and _reaches_root(self):
            h.handle(record)
    except Exception:  # noqa: BLE001 - logging must never fail because of the SDK
        pass


def _wrap_call_handlers() -> None:
    """Put the SDK's callHandlers on ``logging.Logger`` unless it is there
    already (on top, or under a wrapper something put on it since)."""
    global _ORIG_CALL_HANDLERS, _IN_CHAIN
    current = logging.Logger.callHandlers
    if current is _call_handlers or (_IN_CHAIN and current is not _ORIG_CALL_HANDLERS):
        return
    _ORIG_CALL_HANDLERS, _IN_CHAIN = current, True
    setattr(logging.Logger, "callHandlers", _call_handlers)


def _attach_handler() -> None:
    """Let the SDK's handler see each record that reaches the root logger. It
    is not added to the root's handlers: an app that checks them
    (``hasHandlers()``, ``logging.basicConfig``, the first module-level
    ``logging.warning``) sets its logging up as it would without the SDK."""
    global _HANDLER
    if _HANDLER is None:
        _HANDLER = Handler()
    _wrap_call_handlers()


def _detach_handler() -> None:
    """Stop seeing records. When something wrapped the SDK's callHandlers
    since, that wrapper stays and the SDK's part passes records through."""
    global _IN_CHAIN
    if _IN_CHAIN and logging.Logger.callHandlers is _call_handlers:
        setattr(logging.Logger, "callHandlers", _ORIG_CALL_HANDLERS)
        _IN_CHAIN = False


def _reattach_tick() -> None:
    """Put the SDK's callHandlers back when something restored the one it
    wrapped (the worker runs this every few seconds)."""
    if _ACTIVE is not None and not _ACTIVE.stopped:
        _wrap_call_handlers()


# --- uncaught exceptions ---------------------------------------------------------------

_PREV_SYS_HOOK: Any = None
_PREV_THREAD_HOOK: Any = None
SYS_HOOK_SEVERITY = (C.SEV_FATAL, "FATAL")
THREAD_HOOK_SEVERITY = (C.SEV_ERROR, "ERROR")


def _record_uncaught(exc_type: Any, exc: Any, tb: Any, sev: Tuple[int, str]) -> None:
    pipe = _ACTIVE
    if pipe is None:
        return
    try:
        pipe.offer_uncaught(exc_type, exc, tb, sev[0], sev[1])
        pipe.flush(pipe.shutdown_timeout)
    except Exception:  # noqa: BLE001
        pass


def _sys_hook(exc_type: Any, exc: Any, tb: Any) -> None:
    """``sys.excepthook``: record the exception (FATAL), flush, then the
    previous hook, exactly once. Ctrl-C (KeyboardInterrupt) is not an error
    of the app and is not recorded."""
    try:
        if not (isinstance(exc_type, type) and issubclass(exc_type, KeyboardInterrupt)):
            _record_uncaught(exc_type, exc, tb, SYS_HOOK_SEVERITY)
    finally:
        prev = _PREV_SYS_HOOK if callable(_PREV_SYS_HOOK) else sys.__excepthook__
        prev(exc_type, exc, tb)


def _thread_hook(args: Any) -> None:
    """``threading.excepthook``: record the exception (ERROR), flush, then the
    previous hook, exactly once. SystemExit in a thread is not an error (the
    runtime's hook ignores it too)."""
    try:
        if not (isinstance(args.exc_type, type) and issubclass(args.exc_type, SystemExit)):
            _record_uncaught(args.exc_type, args.exc_value, args.exc_traceback, THREAD_HOOK_SEVERITY)
    finally:
        prev = _PREV_THREAD_HOOK if callable(_PREV_THREAD_HOOK) else getattr(threading, "__excepthook__", None)
        if prev is not None:
            prev(args)


def _install_hooks() -> None:
    """Install both hooks once; a second init() keeps the first one's
    previous hooks (one hook, chained once)."""
    global _PREV_SYS_HOOK, _PREV_THREAD_HOOK
    if sys.excepthook is not _sys_hook:
        _PREV_SYS_HOOK = sys.excepthook
        sys.excepthook = _sys_hook
    if threading.excepthook is not _thread_hook:
        _PREV_THREAD_HOOK = threading.excepthook
        threading.excepthook = _thread_hook


def _restore_hooks() -> None:
    """Put the previous hooks back, only where the SDK's is still installed."""
    global _PREV_SYS_HOOK, _PREV_THREAD_HOOK
    if sys.excepthook is _sys_hook:
        sys.excepthook = _PREV_SYS_HOOK if callable(_PREV_SYS_HOOK) else sys.__excepthook__
        _PREV_SYS_HOOK = None
    if threading.excepthook is _thread_hook:
        threading.excepthook = _PREV_THREAD_HOOK if callable(_PREV_THREAD_HOOK) else getattr(threading, "__excepthook__", threading.excepthook)
        _PREV_THREAD_HOOK = None


def hooks_installed() -> bool:
    return sys.excepthook is _sys_hook or threading.excepthook is _thread_hook


# --- the lifecycle -------------------------------------------------------------------

_FORK_REGISTERED = False


def _after_fork_in_child() -> None:
    pipe = _ACTIVE
    if pipe is not None:
        _EXPORT_THREADS.clear()
        pipe.after_fork()


def start(pipe: Pipeline) -> None:
    """Make ``pipe`` the active pipeline: the handler, the hooks, the worker."""
    global _ACTIVE, _FORK_REGISTERED
    _ACTIVE = pipe
    pipe.on_tick = _reattach_tick
    _attach_handler()
    _install_hooks()
    if not _FORK_REGISTERED and hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=_after_fork_in_child)
        _FORK_REGISTERED = True
    pipe.start()


def stop(timeout: float, *, export: bool = True) -> bool:
    """Stop the active pipeline (a last export and summary unless ``export``
    is False), take the handler off the root logger and put the previous
    exception hooks back."""
    global _ACTIVE
    pipe, _ACTIVE = _ACTIVE, None
    _detach_handler()
    _restore_hooks()
    if pipe is None:
        return True
    if not export:
        pipe.stopped = True
        with pipe._cond:
            pipe._cond.notify_all()
        return True
    return pipe.shutdown(timeout)


def active() -> Optional[Pipeline]:
    return _ACTIVE


def reset_for_tests() -> None:
    stop(0.0, export=False)
    STATS.reset()
