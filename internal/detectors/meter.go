package detectors

import (
	"sort"
	"strconv"
	"sync"
	"time"
)

// meter.go is the per-org, per-adapter cost line: calls, failures, latency
// and usage in the adapter's own unit. A cost is shown only when the price
// book prices that unit; otherwise the line reads "unpriced". This package
// adds no price value (prices change only through tokcron).

// Unpriced is the cost display of a line whose unit the price book does not
// price.
const Unpriced = "unpriced"

// CostLine is the running count for one organization and adapter.
type CostLine struct {
	Org      string      `json:"org"`
	Adapter  Kind        `json:"adapter"`
	Detector string      `json:"detector"`
	Unit     PricingUnit `json:"unit"`
	Calls    int64       `json:"calls"`
	Timeouts int64       `json:"timeouts"`
	Errors   int64       `json:"errors"`
	Refused  int64       `json:"refused"`
	// FailOpenMisses counts calls that failed under an open fail mode: the
	// criterion was not enforced for that request.
	FailOpenMisses int64 `json:"fail_open_misses"`
	Units          int64 `json:"units"`
	LatencyMillis  int64 `json:"latency_ms_total"`
}

// PriceBook returns the price of one unit in US dollars; ok false means the
// unit is not priced. nil prices nothing.
type PriceBook func(unit PricingUnit) (usdPerUnit float64, ok bool)

// PricedLine is a cost line with its cost, when the price book prices it.
type PricedLine struct {
	CostLine
	// Priced reports whether CostUSD is set.
	Priced bool `json:"priced"`
	// CostUSD is Units times the unit price; meaningful only when Priced.
	CostUSD float64 `json:"cost_usd"`
	// Cost is the display: the cost, or Unpriced.
	Cost string `json:"cost"`
}

type meterKey struct {
	org      string
	adapter  Kind
	detector string
}

// Meter counts detector calls. The zero value is ready; it is safe for
// concurrent use. State is per process (a replica's own counts), like the
// gateway's other in-process counters.
type Meter struct {
	mu    sync.Mutex
	lines map[meterKey]*CostLine
}

func (m *Meter) line(org string, a Adapter, detector string) *CostLine {
	if m.lines == nil {
		m.lines = map[meterKey]*CostLine{}
	}
	k := meterKey{org, a.Kind, detector}
	l := m.lines[k]
	if l == nil {
		l = &CostLine{Org: org, Adapter: a.Kind, Detector: detector, Unit: a.Unit}
		m.lines[k] = l
	}
	return l
}

// Record counts one call of detector (an adapter of a's row) for org. units
// is the usage the vendor reported in a.Unit; 0 counts one when the unit is
// per request or per call. A nil Meter records nothing.
func (m *Meter) Record(org string, a Adapter, detector string, units int64, latency time.Duration, o Outcome) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.line(org, a, detector)
	l.Calls++
	l.LatencyMillis += latency.Milliseconds()
	switch o {
	case OutcomeTimeout:
		l.Timeouts++
	case OutcomeError:
		l.Errors++
	case OutcomeRefused:
		l.Refused++
	}
	if units <= 0 && o == OutcomeOK && (a.Unit == UnitRequest || a.Unit == UnitCall) {
		units = 1
	}
	if units > 0 {
		l.Units += units
	}
}

// Miss counts one fail-open miss (the criterion passed unenforced).
func (m *Meter) Miss(org string, a Adapter, detector string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.line(org, a, detector).FailOpenMisses++
}

// Lines returns org's cost lines ("" for every org), priced by book, sorted
// by adapter then detector.
func (m *Meter) Lines(org string, book PriceBook) []PricedLine {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	var out []PricedLine
	for k, l := range m.lines {
		if org != "" && k.org != org {
			continue
		}
		out = append(out, Price(*l, book))
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Org != out[j].Org {
			return out[i].Org < out[j].Org
		}
		if out[i].Adapter != out[j].Adapter {
			return out[i].Adapter < out[j].Adapter
		}
		return out[i].Detector < out[j].Detector
	})
	return out
}

// Price prices one line: Units times the unit price when book prices the
// line's unit, else Unpriced.
func Price(l CostLine, book PriceBook) PricedLine {
	p := PricedLine{CostLine: l, Cost: Unpriced}
	if book == nil {
		return p
	}
	if price, ok := book(l.Unit); ok {
		p.Priced = true
		p.CostUSD = float64(l.Units) * price
		p.Cost = formatUSD(p.CostUSD)
	}
	return p
}

// formatUSD renders a cost in US dollars to six decimals. no-bare-usd:allow:
// the usage lines are read only by the AI gateway's admin detectors page.
func formatUSD(v float64) string {
	return "$" + strconv.FormatFloat(v, 'f', 6, 64)
}
