"""Runtime metrics (``metrics="runtime"``): the curated process series.

They come from the apm add-on (``pip install "superbased-sdk[apm]"``:
``opentelemetry-instrumentation-system-metrics`` and ``psutil``), on a
private ``MeterProvider`` (never the global one), exported with cumulative
temporality to the gateway's metrics URL every ``metrics_interval_ms``. The
core never imports the add-on at load time: it is imported only when
metrics are asked for and the add-on is there.
"""

from __future__ import annotations

import gzip
import importlib.util
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Mapping, Optional

from . import _collectors as C
from . import _export, _logs

# The add-on's modules: both must import.
ADDON_MODULES = ("opentelemetry.instrumentation.system_metrics", "psutil")

# The instrumentor's config: exactly the metrics of the contract's emits.python
# rows, so nothing else is ever created on the private provider.
INSTRUMENT_CONFIG: Dict[str, Any] = {
    "process.cpu.time": ["user", "system"],
    "process.cpu.utilization": None,
    "process.memory.usage": None,
    "process.thread.count": None,
    "process.open_file_descriptor.count": None,  # Linux and macOS only (the instrumentor skips Windows)
    "cpython.gc.collections": None,
}
EMITTED = tuple(INSTRUMENT_CONFIG)


def addon_available() -> bool:
    """Whether the add-on's modules can be imported (none is imported here)."""
    try:
        return all(importlib.util.find_spec(m) is not None for m in ADDON_MODULES)
    except (ImportError, ValueError):
        return False


def python_ok() -> bool:
    return sys.version_info[:2] >= C.MIN_PYTHON_FOR_METRICS


class _Stats:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.exports = 0
        self.failed_exports = 0

    def snapshot(self) -> Dict[str, int]:
        with self.lock:
            return {"metrics_exports": self.exports, "metrics_failed_exports": self.failed_exports}


STATS = _Stats()


def _cumulative() -> Dict[type, Any]:
    from opentelemetry.sdk.metrics import (
        Counter,
        Histogram,
        ObservableCounter,
        ObservableGauge,
        ObservableUpDownCounter,
        UpDownCounter,
    )
    from opentelemetry.sdk.metrics.export import AggregationTemporality

    kinds: Any = [Counter, UpDownCounter, Histogram, ObservableCounter, ObservableUpDownCounter, ObservableGauge]
    try:
        from opentelemetry.sdk.metrics import _Gauge as Gauge  # newer SDKs

        kinds.append(Gauge)
    except ImportError:
        pass
    return {k: AggregationTemporality.CUMULATIVE for k in kinds}


def make_exporter(
    url: str,
    headers: Mapping[str, str],
    timeout: float,
    *,
    post: Optional[_logs.PostFn] = None,
    now_ms: Optional[Callable[[], int]] = None,
    wall: Optional[Callable[[], datetime]] = None,
) -> Any:
    """A MetricExporter that posts OTLP protobuf to ``url``, cumulative for
    every instrument (whatever OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE
    says), with the logs exporter's refusal handling."""
    from opentelemetry.exporter.otlp.proto.common.metrics_encoder import encode_metrics
    from opentelemetry.sdk.metrics.export import MetricExporter, MetricExportResult

    t0 = time.monotonic()

    class Exporter(MetricExporter):
        def __init__(self) -> None:
            super().__init__(preferred_temporality=_cumulative())
            self.url = url
            self.headers = dict(headers)
            self.closed = False
            self.signal = _logs.Signal(
                C.SIGNAL_METRICS,
                now_ms=now_ms or (lambda: int((time.monotonic() - t0) * 1000)),
                wall=wall or (lambda: datetime.now(timezone.utc)),
            )
            self._post = post or _logs._post

        def export(self, metrics_data: Any, timeout_millis: float = 10_000, **kwargs: Any) -> Any:
            if self.closed or self.signal.state == C.STATE_SIGNAL_REFUSED:
                return MetricExportResult.FAILURE
            prev = getattr(_export._tls, "inside", False), getattr(_export._tls, "quiet", True)
            _export._tls.inside, _export._tls.quiet = True, True
            try:
                data = gzip.compress(bytes(encode_metrics(metrics_data).SerializeToString()))
                hdrs = {"Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"}
                hdrs.update(self.headers)
                resp = self._post(self.url, data, hdrs, timeout)
                ok = self.signal.answer(resp) == C.ANSWER_OK
            except Exception:  # noqa: BLE001 - an exporter never raises into the reader
                ok = False
            finally:
                _export._tls.inside, _export._tls.quiet = prev
            with STATS.lock:
                if ok:
                    STATS.exports += 1
                else:
                    STATS.failed_exports += 1
            return MetricExportResult.SUCCESS if ok else MetricExportResult.FAILURE

        def force_flush(self, timeout_millis: float = 10_000) -> bool:
            return True

        def shutdown(self, timeout_millis: float = 30_000, **kwargs: Any) -> None:
            self.closed = True

    return Exporter()


class Runtime:
    """The private MeterProvider, its reader and the add-on's instrumentor."""

    def __init__(
        self,
        opts: C.CollectorOptions,
        *,
        url: str,
        headers: Mapping[str, str],
        resource: Mapping[str, Any],
        export_timeout: float = 5.0,
        post: Optional[_logs.PostFn] = None,
    ) -> None:
        self.opts = opts
        self.url = url
        self.headers = dict(headers)
        self.resource = C.collector_resource(resource, str(uuid.uuid4()))
        self.export_timeout = export_timeout
        self._post = post
        self.provider: Any = None
        self.exporter: Any = None
        self._build()

    def _build(self) -> None:
        from opentelemetry.instrumentation.system_metrics import SystemMetricsInstrumentor
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
        from opentelemetry.sdk.metrics.view import DropAggregation, View
        from opentelemetry.sdk.resources import Resource

        self.exporter = make_exporter(self.url, self.headers, self.export_timeout, post=self._post)
        reader = PeriodicExportingMetricReader(
            self.exporter,
            export_interval_millis=self.opts.metrics_interval_ms,
            export_timeout_millis=self.export_timeout * 1000,
        )
        views = [View(instrument_name=name) for name in EMITTED]
        views.append(View(instrument_name="*", aggregation=DropAggregation()))
        self.provider = MeterProvider(
            resource=Resource(self.resource),
            metric_readers=[reader],
            views=views,
            shutdown_on_exit=False,  # the SDK's own exit hook stops it, once
        )
        # A private instrumentor (not the library's singleton, which an app
        # may use for its own provider): its own process handle and config.
        inst = object.__new__(SystemMetricsInstrumentor)
        SystemMetricsInstrumentor.__init__(inst, config=dict(INSTRUMENT_CONFIG))
        inst._instrument(meter_provider=self.provider)

    def after_fork(self) -> None:
        """In a forked child: the parent's provider sends nothing more; a new
        one measures this process under a new instance id."""
        old_exporter, old_provider = self.exporter, self.provider
        if old_exporter is not None:
            old_exporter.closed = True
        try:
            if old_provider is not None:
                old_provider.shutdown(timeout_millis=100)
        except Exception:  # noqa: BLE001
            pass
        self.resource = C.fork_resource(self.resource, _logs.process_instance_id(), str(uuid.uuid4()))
        try:
            self._build()
        except Exception:  # noqa: BLE001
            self.provider = self.exporter = None

    def state(self) -> str:
        return self.exporter.signal.current() if self.exporter is not None else C.STATE_OFF

    def on_whoami(self, body: Any) -> None:
        reason = C.whoami_refuses(body, C.SIGNAL_METRICS)
        if reason and self.exporter is not None:
            self.exporter.signal.refuse(reason)

    def flush(self, timeout: float) -> bool:
        prov = self.provider
        if prov is None:
            return True
        return _export._run_bounded(lambda: prov.force_flush(int(timeout * 1000)), timeout)

    def shutdown(self, timeout: float) -> bool:
        prov, self.provider = self.provider, None
        if prov is None:
            return True
        return _export._run_bounded(lambda: prov.shutdown(timeout_millis=timeout * 1000), timeout)


_ACTIVE: Optional[Runtime] = None
_FORK_REGISTERED = False


def _after_fork_in_child() -> None:
    rt = _ACTIVE
    if rt is not None:
        rt.after_fork()


def start(rt: Runtime) -> None:
    global _ACTIVE, _FORK_REGISTERED
    _ACTIVE = rt
    if not _FORK_REGISTERED and hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=_after_fork_in_child)
        _FORK_REGISTERED = True


def stop(timeout: float) -> bool:
    global _ACTIVE
    rt, _ACTIVE = _ACTIVE, None
    return rt.shutdown(timeout) if rt is not None else True


def active() -> Optional[Runtime]:
    return _ACTIVE


def reset_for_tests() -> None:
    exp = getattr(_ACTIVE, "exporter", None)
    if exp is not None:
        exp.closed = True
    stop(1.0)
    STATS.reset()
