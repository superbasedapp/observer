#!/usr/bin/env python3
"""An app's own metrics through a stock OpenTelemetry meter provider, for the
logs-and-metrics scenario's Metrics page check (e2e.py app_metrics_checks).

No superbased SDK: the documented way to send your own instruments
(docs/sdk/app-metrics.md) is an OpenTelemetry meter provider with the OTLP
metrics exporter, pointed at the gateway with the app's key. The runner
passes the address and the key in OTEL_EXPORTER_OTLP_METRICS_* and the app's
name in OTEL_SERVICE_NAME; nothing here prints them.

Records a counter with an attribute and a histogram with a known set of
values, exports once at shutdown and writes what it recorded and how the
export went to --out:

  python app_metrics.py --out app-metrics.json
"""

from __future__ import annotations

import argparse
import json
import sys

# What the scenario records; e2e.py APP_METRICS_* reads the record back.
COUNTER = "e2e.orders"
COUNTER_ATTR = "payment.method"
COUNTER_ADDS = {"card": [1, 1, 1, 1], "cash": [3]}
HISTOGRAM = "e2e.checkout.duration"
HISTOGRAM_VALUES = [10, 20, 30, 40, 50, 60]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    a = p.parse_args()

    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

    results = []

    class Recording(OTLPMetricExporter):
        """The stock exporter, remembering each export's result."""

        def export(self, metrics_data, timeout_millis: float = 10_000, **kw):
            r = super().export(metrics_data, timeout_millis=timeout_millis, **kw)
            results.append(getattr(r, "name", str(r)))
            return r

    # A long interval: the one export is the shutdown's.
    reader = PeriodicExportingMetricReader(Recording(), export_interval_millis=600_000)
    provider = MeterProvider(metric_readers=[reader])
    meter = provider.get_meter("planea-e2e")
    orders = meter.create_counter(COUNTER, unit="{order}", description="Orders placed")
    for method, adds in COUNTER_ADDS.items():
        for n in adds:
            orders.add(n, {COUNTER_ATTR: method})
    duration = meter.create_histogram(HISTOGRAM, unit="ms", description="Checkout time")
    for v in HISTOGRAM_VALUES:
        duration.record(v, {"http.route": "/pay"})
    provider.shutdown()

    record = {
        "counter": COUNTER, "counter_attr": COUNTER_ATTR,
        "counter_totals": {k: sum(v) for k, v in COUNTER_ADDS.items()},
        "histogram": HISTOGRAM, "histogram_count": len(HISTOGRAM_VALUES), "histogram_sum": sum(HISTOGRAM_VALUES),
        "exports": results,
    }
    with open(a.out, "w") as f:
        json.dump(record, f, indent=2)
    return 0 if results and all(r == "SUCCESS" for r in results) else 4


if __name__ == "__main__":
    sys.exit(main())
