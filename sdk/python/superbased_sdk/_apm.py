"""init()'s logs, uncaught exceptions and runtime metrics: one entry point.

``resolve`` reads the options (an invalid argument raises before init()
changes anything); ``configure`` starts, keeps or replaces the logs pipeline
and the metrics runtime for the destination plan; ``snapshot`` is their part
of ``diagnostics()``. Logs and metrics go only to the organization's gateway
(``<gateway>/v1/logs`` and ``/v1/metrics``) with the trace export's
credential; a destination with no online leg sends neither.
"""

from __future__ import annotations

import atexit
import logging
import threading
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from . import _collectors as C
from . import _http, _logs, _metrics

LOG = logging.getLogger("superbased_sdk")

_lock = threading.RLock()
_OPTS = C.CollectorOptions()
_START: Dict[str, str] = {"logs": C.STATE_OFF, "metrics": C.STATE_OFF}
_KEY: Any = None
_SHUTDOWN_TIMEOUT = 2.0
_SAID: "set[str]" = set()
_ATEXIT = False
_WHOAMI: Optional[threading.Thread] = None


def resolve(
    env: Mapping[str, str],
    *,
    logs: Optional[str] = None,
    log_level: Optional[str] = None,
    log_rate: Optional[int] = None,
    log_body_max_chars: Optional[int] = None,
    log_attributes: Optional[bool] = None,
    metrics: Optional[str] = None,
    metrics_interval: Optional[float] = None,
) -> C.CollectorOptions:
    """The collector options (``_collectors.resolve_options``)."""
    return C.resolve_options(
        env,
        logs=logs,
        log_level=log_level,
        log_rate=log_rate,
        log_body_max_chars=log_body_max_chars,
        log_attributes=log_attributes,
        metrics=metrics,
        metrics_interval=metrics_interval,
    )


def _say(level: int, msg: str) -> None:
    """One line per message per process, on the SDK's logger (never exported)."""
    with _lock:
        if msg in _SAID:
            return
        _SAID.add(msg)
    LOG.log(level, "superbased_sdk: %s", msg)


def configure(
    opts: C.CollectorOptions,
    plan: Any,
    env: Mapping[str, str],
    *,
    resource: Mapping[str, Any],
    capture_content: bool,
    mask: Optional[C.MaskFn],
    export_timeout: float,
    shutdown_timeout: float,
    api_timeout: float,
    post: Optional[_logs.PostFn] = None,
    runtime: Optional[C.Runtime] = None,
    metrics_factory: Optional[Callable[..., Any]] = None,
) -> Tuple[str, str, Tuple[str, ...]]:
    """Start the collectors ``opts`` asks for. The same options and plan as
    the running ones keep them (and their hooks) as they are. Returns the
    (logs, metrics) start states and the notes said. ``post``, ``runtime``
    and ``metrics_factory`` are seams for tests."""
    global _OPTS, _KEY, _SHUTDOWN_TIMEOUT, _ATEXIT
    for w in opts.warnings:
        _say(logging.WARNING, w)
    online = bool(getattr(plan, "online_enabled", False))
    headers = plan.online_headers() if online else {}
    gateway = (getattr(plan, "gateway_url", "") or "").rstrip("/")
    key = (
        C.CollectorOptions(**{f: getattr(opts, f) for f in _OPT_FIELDS}),
        online,
        gateway,
        tuple(sorted(headers.items())),
        capture_content,
        id(mask) if mask is not None else None,
        tuple(sorted((k, str(v)) for k, v in resource.items())),
        export_timeout,
        runtime,
        metrics_factory,
    )
    with _lock:
        _SHUTDOWN_TIMEOUT = shutdown_timeout
        if key == _KEY:
            return _START["logs"], _START["metrics"], ()
    _stop(shutdown_timeout)
    rt = runtime or C.Runtime(
        online=online,
        serverless=C.serverless(env),
        addon=_metrics.addon_available(),
        python_ok=_metrics.python_ok(),
    )
    logs_state, metrics_state, notes = C.start_states(opts, rt)
    for n in notes:
        _say(logging.WARNING if n == C.NOTE_ADDON else logging.INFO, n)
    pipe: Optional[_logs.Pipeline] = None
    if logs_state == C.STATE_ON:
        pipe = _logs.Pipeline(
            opts,
            url=gateway + C.LOGS_PATH,
            headers=headers,
            resource=resource,
            capture_content=capture_content,
            mask=mask,
            export_timeout=export_timeout,
            shutdown_timeout=shutdown_timeout,
            post=post,
        )
        _logs.start(pipe)
    mrt: Optional[_metrics.Runtime] = None
    if metrics_state == C.STATE_ON:
        try:
            make = metrics_factory or _metrics.Runtime
            mrt = make(
                opts,
                url=gateway + C.METRICS_PATH,
                headers=headers,
                resource=resource,
                export_timeout=export_timeout,
                post=post,
            )
            _metrics.start(mrt)
        except Exception as exc:  # noqa: BLE001 - a broken add-on never breaks init()
            metrics_state = C.STATE_UNAVAILABLE
            note = f"runtime metrics could not start ({type(exc).__name__}: {exc}); they are off"
            notes += (note,)
            _say(logging.WARNING, note)
    with _lock:
        _OPTS = opts
        _START["logs"], _START["metrics"] = logs_state, metrics_state
        _KEY = key
        if not _ATEXIT:
            atexit.register(_at_exit)
            _ATEXIT = True
    if pipe is not None or mrt is not None:
        _ask_whoami(gateway, headers, api_timeout, pipe, mrt)
    return logs_state, metrics_state, notes


_OPT_FIELDS = tuple(f for f in C.CollectorOptions.__dataclass_fields__ if f != "warnings")


def _ask_whoami(gateway: str, headers: Mapping[str, str], timeout: float, pipe: Any, mrt: Any) -> None:
    """Ask the gateway once whether the key and the organization take logs
    and metrics. The answer may come after init() returned; a missing
    field, a failed call or a non-200 answer leaves the collectors on."""
    global _WHOAMI

    def run() -> None:
        try:
            resp = _http.request("GET", gateway + C.WHOAMI_PATH, headers=headers, timeout=timeout)
        except Exception:  # noqa: BLE001
            return
        if resp.status != 200 or not isinstance(resp.body, Mapping):
            return
        apply_whoami(resp.body, pipe, mrt)

    t = threading.Thread(target=run, name="superbased-sdk-whoami", daemon=True)
    _WHOAMI = t
    t.start()


def apply_whoami(body: Any, pipe: Any = None, mrt: Any = None) -> None:
    """Apply a whoami answer to the running collectors."""
    if pipe is not None:
        pipe.on_whoami(body)
    if mrt is not None:
        mrt.on_whoami(body)


def wait_whoami(timeout: float = 5.0) -> None:
    """Tests: wait for the whoami call to finish."""
    t = _WHOAMI
    if t is not None:
        t.join(timeout)


def collector_states() -> Dict[str, str]:
    pipe = _logs.active()
    logs = pipe.signal.current() if pipe is not None and not pipe.stopped else _START["logs"]
    mrt = _metrics.active()
    metrics = mrt.state() if mrt is not None else _START["metrics"]
    return {"logs": logs, "exceptions": logs, "metrics": metrics}


def snapshot() -> Dict[str, Any]:
    """The keys diagnostics() adds (contract section diagnostics)."""
    out: Dict[str, Any] = {
        "logs": _OPTS.logs,
        "logs_source": _OPTS.logs_source,
        "log_floor": _OPTS.log_floor,
        "metrics": _OPTS.metrics,
        "metrics_source": _OPTS.metrics_source,
        "collectors": collector_states(),
    }
    out.update(_logs.STATS.snapshot())
    out.update(_metrics.STATS.snapshot())
    return out


def flush(timeout: float) -> bool:
    """Export the queued log records and the metrics now, bounded."""
    ok = True
    pipe = _logs.active()
    if pipe is not None:
        ok = pipe.flush(timeout) and ok
    mrt = _metrics.active()
    if mrt is not None:
        ok = mrt.flush(timeout) and ok
    return ok


def begin_shutdown(timeout: float) -> Callable[[float], bool]:
    """Stop both collectors on a helper thread, now; the returned function
    waits for them at most the seconds it is given. init() can start them
    again."""
    global _KEY
    with _lock:
        _KEY = None
        _START["logs"], _START["metrics"] = C.STATE_OFF, C.STATE_OFF
    if _logs.active() is None and _metrics.active() is None:
        return lambda _left: True
    done = threading.Event()
    ok = [False]

    def run() -> None:
        try:
            ok[0] = _stop(timeout)
        finally:
            done.set()

    threading.Thread(target=run, name="superbased-sdk-collectors-stop", daemon=True).start()
    return lambda left: done.wait(max(0.0, left)) and ok[0]


def _stop(timeout: float) -> bool:
    a = _logs.stop(timeout)
    b = _metrics.stop(timeout)
    return a and b


def _at_exit() -> None:
    try:
        _stop(_SHUTDOWN_TIMEOUT)
    except Exception:  # noqa: BLE001
        pass


def reset_for_tests() -> None:
    global _OPTS, _KEY
    wait_whoami(1.0)
    _logs.reset_for_tests()
    _metrics.reset_for_tests()
    with _lock:
        _OPTS = C.CollectorOptions()
        _START["logs"], _START["metrics"] = C.STATE_OFF, C.STATE_OFF
        _KEY = None
        _SAID.clear()
