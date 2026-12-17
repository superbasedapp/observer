"""Export plumbing: a failure-counting exporter wrapper, a switchable span
processor, quiet logging and the diagnostics snapshot.

The SDK adds exactly ONE span processor (``SwitchableProcessor``) to whichever
TracerProvider holds the app's spans: its own provider, or one the host
already registered. Re-running ``init()`` swaps the processor's delegate
(a BatchSpanProcessor over a ``CountingExporter``) instead of adding another
processor, so spans are never exported twice or lost to an orphaned provider.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import urllib.parse
from typing import Any, Dict, Mapping, Optional, Sequence

from opentelemetry.sdk.trace.export import SpanExporter

from . import _planrefusal

LOG = logging.getLogger("superbased_sdk")

# How often (seconds) the SDK may write its one-line export-failure summary.
FAILURE_LOG_INTERVAL = 60.0

_tls = threading.local()


class _Stats:
    """Process-wide export counters; one lock, read by diagnostics()."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        # A counter generation: an exporter thread that outlives a reset (an
        # abandoned export still retrying) must not write into the new run.
        self.generation = getattr(self, "generation", -1) + 1
        self.handed_spans = 0
        self.exported_spans = 0
        self.abandoned_spans = 0
        self.failed_exports = 0
        self.dropped_spans = 0
        self.last_error = ""
        self.last_error_at = 0.0
        self.last_logged_at = 0.0
        self.unlogged_failures = 0


STATS = _Stats()


def _stale() -> bool:
    """True on a thread whose export began before the last STATS.reset()."""
    gen = getattr(_tls, "gen", None)
    return gen is not None and gen != STATS.generation


def _note_error(message: str) -> None:
    with STATS.lock:
        if _stale():
            return
        STATS.last_error = message[:500]
        STATS.last_error_at = time.time()


class _ExportLogFilter(logging.Filter):
    """Drops log records emitted on the thread that is inside our exporter's
    ``export()``/``shutdown()``, keeping the message as ``last_error``. Records
    from the host's own exporters (other threads, or outside our call) pass."""

    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(_tls, "inside", False) and getattr(_tls, "quiet", True):
            if record.levelno >= logging.WARNING:
                try:
                    _note_error(record.getMessage())
                except Exception:  # noqa: BLE001 - a bad format string must not escape
                    pass
            return False
        return True


_FILTER = _ExportLogFilter()
_QUIET_PREFIXES = ("opentelemetry.exporter", "urllib3", "requests")


def install_quiet_filter() -> None:
    """Attach the filter to every exporter-related logger that exists now.
    Idempotent; called after the exporter (and so its loggers) is created."""
    names = [n for n in list(logging.root.manager.loggerDict) if n.startswith(_QUIET_PREFIXES)]
    names.append("opentelemetry.exporter.otlp.proto.http.trace_exporter")
    for name in names:
        lg = logging.getLogger(name)
        if _FILTER not in lg.filters:
            lg.addFilter(_FILTER)


# A credential-provider session (the exporter loads it by entry point when
# one of these is set) is the exporter's own; the SDK passes it no session.
_CREDENTIAL_PROVIDER_ENV = (
    "OTEL_PYTHON_EXPORTER_OTLP_HTTP_CREDENTIAL_PROVIDER",
    "OTEL_PYTHON_EXPORTER_OTLP_HTTP_TRACES_CREDENTIAL_PROVIDER",
)


def note_export_answer(status: int, body: Any, headers: Optional[Mapping[str, Any]]) -> bool:
    """An OTLP export's HTTP answer: when the org's plan refused it (403
    ``plan_required``, or a 429 over the plan's allowance), keep the refusal
    for ``diagnostics()["plan_refusal"]`` and write one warning line (message
    and upgrade URL) at most once a minute. True when it was one."""
    refusal = _planrefusal.parse_plan_refusal(status, body, headers)
    if refusal is None:
        return False
    _planrefusal.note(refusal, log_as="trace export")
    return True


# The last refused export answer's non-secret facts (status, error code,
# message, upgrade_url, resets_at, at): setup's hello reads it to say why
# its span was refused, a plan refusal or not (an organization's own cap
# answers 429 with no upgrade_url, which is not a plan refusal).
_LAST_ANSWER: Dict[str, Any] = {}
_LAST_ANSWER_LOCK = threading.Lock()


def _record_answer(status: int, raw: Any) -> None:
    import json as _json

    body: Any = None
    try:
        body = _json.loads(raw) if isinstance(raw, (bytes, str)) and raw else None
    except ValueError:
        body = None
    b = body if isinstance(body, dict) else {}
    q = b.get("quota")
    quota: Dict[str, Any] = q if isinstance(q, dict) else {}
    facts = {
        "status": status,
        "error": str(b.get("error") or ""),
        "message": str(b.get("message") or ""),
        "upgrade_url": str(b.get("upgrade_url") or ""),
        "resets_at": str(quota.get("resets_at") or ""),
        "at": time.time(),
    }
    with _LAST_ANSWER_LOCK:
        _LAST_ANSWER.clear()
        _LAST_ANSWER.update(facts)


def last_answer() -> Dict[str, Any]:
    """The last refused (401, 403 or 429) export answer's facts, or {}."""
    with _LAST_ANSWER_LOCK:
        return dict(_LAST_ANSWER)


# What a 401 from the organization's trace export says, by where the SDK key
# came from (the plan's credential_source), instead of only the exporter's
# "Failed to export spans batch code: 401" (review AE-13); contract
# export_unauthorized. The other SDKs have the same table.
_FIX_ORG_KEY = "check that it is a current key of this organization"
_UNAUTHORIZED = {
    "argument": "the key came from the app's init options: " + _FIX_ORG_KEY,
    "env": "the key came from the environment (SUPERBASED_API_KEY): " + _FIX_ORG_KEY,
    "file": "the key came from this machine's sign-in file: sign in again with `observer sdk sign-in`",
    "sdk_file": "the key came from the SDK key file: run `uvx superbased-sdk setup --online --replace` "
    "(or `npx @superbased/sdk setup --online --replace`)",
    "": "no key was sent: set SUPERBASED_API_KEY, or sign in with `observer sdk sign-in`",
}


def unauthorized_text(key_source: str) -> str:
    """The one line a 401 from the organization's trace export reads as."""
    return "the organization refused the SDK key (HTTP 401); " + _UNAUTHORIZED.get(key_source, _UNAUTHORIZED[""])


def _on_export_response(resp: Any, *args: Any, **kwargs: Any) -> None:
    try:
        if resp.status_code == 401 and getattr(_tls, "inside", False):
            _tls.unauthorized = True
        if resp.status_code in (401, 403, 429):
            _record_answer(resp.status_code, resp.content)
        if resp.status_code in (403, 429):
            note_export_answer(resp.status_code, resp.content, resp.headers)
    except Exception:  # noqa: BLE001 - reading the answer never breaks export
        pass
    return None  # a requests hook that returns None keeps the response


def refusal_session() -> Any:
    """A ``requests.Session`` for the SDK's own OTLP/HTTP exporter whose
    response hook reads a plan refusal (the exporter logs the status but not
    the body that says why). None when ``requests`` is missing or a
    credential-provider session is configured; the exporter then makes its
    own session, as before."""
    if any(os.environ.get(k) for k in _CREDENTIAL_PROVIDER_ENV):
        return None
    try:
        import requests
    except ImportError:
        return None
    session = requests.Session()
    session.hooks["response"].append(_on_export_response)
    return session


class CountingExporter(SpanExporter):
    """Wraps a SpanExporter: never raises, counts failures and dropped spans,
    and (when quiet) keeps the wrapped exporter's warnings out of host logs."""

    def __init__(self, inner: Any, *, quiet: bool = True, name: str = "", key_source: str = "") -> None:
        self._inner = inner
        self._quiet = quiet
        self._name = name  # the destination (local | online), for the first-trace line
        self._key_source = key_source  # where the online key came from, for a 401's line

    def export(self, spans: Sequence[Any]) -> Any:
        from opentelemetry.sdk.trace.export import SpanExportResult

        _tls.inside, _tls.quiet, _tls.unauthorized = True, self._quiet, False
        gen = _tls.gen = STATS.generation
        started = time.time()
        try:
            result = self._inner.export(spans)
        except Exception as exc:  # noqa: BLE001 - an exporter must never raise into the processor
            _note_error(f"{type(exc).__name__}: {exc}")
            result = SpanExportResult.FAILURE
        finally:
            _tls.inside = False
        _first_trace(self._name, spans, result == SpanExportResult.SUCCESS, started)
        _tls.gen = None
        if gen != STATS.generation:  # an export that outlived a reset counts toward nothing
            return result
        n = len(spans)
        if result == SpanExportResult.SUCCESS:
            with STATS.lock:
                # Spans a timed-out flush already wrote off may still arrive.
                late = min(STATS.abandoned_spans, n)
                STATS.abandoned_spans -= late
                STATS.dropped_spans -= late
                STATS.exported_spans += n
        else:
            if self._name == "online" and getattr(_tls, "unauthorized", False):
                _note_error(unauthorized_text(self._key_source))
            with STATS.lock:
                late = min(STATS.abandoned_spans, n)
                STATS.abandoned_spans -= late
                if late == 0:
                    STATS.failed_exports += 1
                    STATS.unlogged_failures += 1
                STATS.dropped_spans += n - late
                if not STATS.last_error:
                    STATS.last_error = "export failed"
                    STATS.last_error_at = time.time()
            maybe_log_failures()
        return result

    def shutdown(self) -> None:
        _tls.inside, _tls.quiet = True, self._quiet
        _tls.gen = STATS.generation
        try:
            self._inner.shutdown()
        except Exception:  # noqa: BLE001
            pass
        finally:
            _tls.inside = False
            _tls.gen = None

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        fn = getattr(self._inner, "force_flush", None)
        if fn is None:
            return True
        try:
            return bool(fn(timeout_millis))
        except Exception:  # noqa: BLE001
            return False


def _first_trace(name: str, spans: Sequence[Any], ok: bool, started: float) -> None:
    """Hand the export's outcome to the first-trace line (plan 3.8): the
    plan refusal this export got, when it got one."""
    from . import _firsttrace

    if not _firsttrace.STATE.on or _firsttrace.STATE.done or not name:
        return
    refusal = None
    if not ok:
        with _planrefusal.LAST.lock:
            last, at = _planrefusal.LAST.refusal, _planrefusal.LAST.at
        if last is not None and at >= started:
            refusal = {"message": getattr(last, "message", ""), "upgrade_url": getattr(last, "upgrade_url", "")}
    _firsttrace.on_export(name, spans, ok, refusal)


def maybe_log_failures(now: Optional[float] = None) -> bool:
    """Write at most one summary line per FAILURE_LOG_INTERVAL. Returns True
    when a line was written."""
    now = time.time() if now is None else now
    with STATS.lock:
        if STATS.unlogged_failures == 0 or now - STATS.last_logged_at < FAILURE_LOG_INTERVAL:
            return False
        n, err, total = STATS.unlogged_failures, STATS.last_error, STATS.dropped_spans
        STATS.unlogged_failures = 0
        STATS.last_logged_at = now
    LOG.warning(
        "superbased_sdk: %d trace export(s) failed since the last report (%d spans dropped in total); last error: %s",
        n,
        total,
        err or "unknown",
    )
    return True


# Attribute enrichers an instrument() target registers (name -> fn(attrs) ->
# extra attributes or None). The SDK exports a copy of a finished span with the
# extra attributes added (never overwriting one the span carries); the original
# span is not changed. Used by the pydantic-ai target, whose OpenInference
# mapping is a span processor rather than an instrumentor.
ENRICHERS: Dict[str, Any] = {}


def enrich(span: Any) -> Any:
    """``span``, or a copy with every registered enricher's attributes added."""
    if not ENRICHERS:
        return span
    try:
        attrs = dict(span.attributes or {})
        added: Dict[str, Any] = {}
        for fn in list(ENRICHERS.values()):
            extra = fn(attrs)
            if extra:
                for k, v in extra.items():
                    if k not in attrs and k not in added:
                        added[k] = v
        if not added:
            return span
        import copy

        from . import _pipeline

        view = copy.copy(span)
        attrs.update(added)
        view._attributes = _pipeline._bounded(attrs, getattr(span, "_attributes", None))
        return view
    except Exception:  # noqa: BLE001 - an enricher never breaks export
        return span


def legs_of(delegate: Any) -> int:
    """How many counted destinations a delegate hands each span to: the
    ``legs`` attribute, else 1. A console-only delegate has 0."""
    n = getattr(delegate, "legs", 1)
    return n if isinstance(n, int) and n >= 0 else 1


class SwitchableProcessor:
    """The one span processor the SDK adds. Forwards to a replaceable delegate,
    stamps identity and per-request attributes the span does not carry, and
    applies the export pipeline (sample filter, should_export, content rules)
    before the delegate sees a finished span."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._delegate: Any = None
        self._stamp: Dict[str, Any] = {}
        self.pipeline: Any = None  # a _pipeline.Pipeline; None: export as is
        self.shutdown_timeout = 2.0

    def swap(self, delegate: Any, stamp: Mapping[str, Any]) -> Any:
        """Install a new delegate; returns the previous one (caller shuts it down)."""
        with self._lock:
            old, self._delegate = self._delegate, delegate
            self._stamp = dict(stamp)
        return old

    def detach(self) -> Any:
        return self.swap(None, {})

    @property
    def delegate(self) -> Any:
        return self._delegate

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        d, stamp = self._delegate, self._stamp
        if d is None:
            return
        from . import _missedcalls

        # A provider call no model span encloses is warned about at its end (L-455).
        _missedcalls.watch_start(span)
        try:
            from . import _context, _keys

            scope = _context.scope_attributes(parent_context)
            existing = span.attributes or {}
            for k, v in scope.items():
                if k not in existing:
                    span.set_attribute(k, v)
            existing = span.attributes or {}
            for k, v in stamp.items():
                if k not in existing:
                    span.set_attribute(k, v)
                elif k == _keys.TAGS and k in scope:
                    span.set_attribute(k, _context.normalize_tags(existing.get(k), v))
        except Exception:  # noqa: BLE001
            pass
        try:
            d.on_start(span, parent_context=parent_context)
        except Exception:  # noqa: BLE001
            pass

    def _on_ending(self, span: Any) -> None:  # newer SDKs call this; nothing to do
        return None

    def on_end(self, span: Any) -> None:
        # The app's token budget leases draw every finished LLM span's
        # tokens, exported or not (ai-apps-seam 2.3).
        from . import _admit

        _admit.draw_from_span(span)
        d = self._delegate
        if d is None:
            return
        from . import _missedcalls

        _missedcalls.watch_end(span)
        if ENRICHERS:
            span = enrich(span)
        p = self.pipeline
        if p is not None:
            from . import _pipeline

            span = _pipeline.decide(span, p)
            if span is None:
                return
        # Counted once per destination the span goes to (review E-31): each
        # destination's exporter counts it as exported or dropped on its own,
        # so a span handed to both counts twice. A delegate without ``legs``
        # is one destination.
        with STATS.lock:
            STATS.handed_spans += legs_of(d)
        try:
            d.on_end(span)
        except Exception:  # noqa: BLE001
            pass

    def shutdown(self) -> None:
        # Called when the HOLDING provider shuts down. Close our delegate, bounded.
        old = self.detach()
        if old is not None:
            shutdown_bounded(old, self.shutdown_timeout)

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        d = self._delegate
        if d is None:
            return True
        try:
            return bool(d.force_flush(timeout_millis))
        except Exception:  # noqa: BLE001
            return False


def _run_bounded(fn: Any, timeout: float) -> bool:
    """Run ``fn`` on a daemon thread; wait at most ``timeout`` seconds. Returns
    True when it finished in time. A stuck exporter cannot block the host."""
    done = threading.Event()

    def target() -> None:
        try:
            fn()
        except Exception:  # noqa: BLE001
            pass
        finally:
            done.set()

    t = threading.Thread(target=target, name="superbased-sdk-flush", daemon=True)
    t.start()
    return done.wait(max(0.0, timeout))


def _pending_locked() -> int:
    return max(0, STATS.handed_spans - STATS.exported_spans - STATS.dropped_spans - STATS.abandoned_spans)


# Contract export_timeout_text: what a timed-out flush or shutdown adds.
TIMEOUT_SETTING_TEXT = "; raise shutdown_timeout (SUPERBASED_SHUTDOWN_TIMEOUT_MS) for a longer wait"
TIMEOUT_LOCALHOST_TEXT = (
    "; an export address names localhost, which can try ::1 first and wait there "
    "(about 2 s a connection on Windows when nothing listens on ::1): use 127.0.0.1"
)
_localhost_export = [False]  # an export address in use has the host localhost


def note_export_addresses(urls: Any) -> None:
    """init()'s exporters: remembers whether one of them names localhost,
    for the timed-out line (only an organization address can by then)."""
    found = False
    for url in urls:
        try:
            found = found or (urllib.parse.urlsplit(url).hostname or "") == "localhost"
        except ValueError:
            continue
    _localhost_export[0] = found


def note_timeout(op: str, timeout: float) -> None:
    """A flush/shutdown ran out of time: count it as a failed export and the
    spans still unresolved as dropped (from the SDK's point of view)."""
    with STATS.lock:
        pending = _pending_locked()
        STATS.failed_exports += 1
        STATS.abandoned_spans += pending
        STATS.dropped_spans += pending
        STATS.unlogged_failures += 1
        STATS.last_error = (
            f"{op} timed out after {timeout:g}s with {pending} span(s) not exported"
            + TIMEOUT_SETTING_TEXT
            + (TIMEOUT_LOCALHOST_TEXT if _localhost_export[0] else "")
            + (f"; exporter: {STATS.last_error}" if STATS.last_error else "")
        )
        STATS.last_error = STATS.last_error[:500]
        STATS.last_error_at = time.time()


def flush_bounded(processor: Any, timeout: float) -> bool:
    """True only when the flush finished in time and no span failed to export,
    was dropped or is still pending, in every quiet mode (review FR-S07)."""
    with STATS.lock:
        dropped_before = STATS.dropped_spans
    ok = [False]

    def run() -> None:
        ok[0] = bool(processor.force_flush(int(timeout * 1000)))

    finished = _run_bounded(run, timeout)
    if not finished:
        note_timeout("flush", timeout)
    with STATS.lock:
        clean = _pending_locked() == 0 and STATS.dropped_spans <= dropped_before
    return finished and ok[0] and clean


def shutdown_bounded(processor: Any, timeout: float) -> bool:
    finished = _run_bounded(processor.shutdown, timeout)
    if not finished:
        note_timeout("shutdown", timeout)
    return finished


def snapshot() -> Dict[str, Any]:
    with STATS.lock:
        return {
            "pending_spans": _pending_locked(),
            "exported_spans": STATS.exported_spans,
            "failed_exports": STATS.failed_exports,
            "dropped_spans": STATS.dropped_spans,
            "last_error": STATS.last_error,
            "last_error_at": STATS.last_error_at,
        }
