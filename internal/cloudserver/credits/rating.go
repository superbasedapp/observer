package credits

import "math"

// Rates are the list prices SandHold usage is rated at.
type Rates struct {
	VCPUHourUSD          float64
	GiBHourUSD           float64
	HibernateGiBHourUSD  float64
	SuspendGiBMonthUSD   float64
	FreePauseBelowUSD    float64
	VaultBusyCPUHourUSD  float64
	CommandFeePer1000USD float64
}

// HoursPerMonth is the month a per-GiB-month price is spread over (730
// hours).
const HoursPerMonth = 730

// ManagedRates are SandHold's managed list prices. The command fee of a closed month is the
// node's rate in force, sent with the close.
var ManagedRates = Rates{
	VCPUHourUSD:          0.04,
	GiBHourUSD:           0.013,
	HibernateGiBHourUSD:  0.0003425,
	SuspendGiBMonthUSD:   0.063,
	FreePauseBelowUSD:    5,
	VaultBusyCPUHourUSD:  0.12,
	CommandFeePer1000USD: 0.03,
}

// Usage is one month of one ref's metered use.
type Usage struct {
	VCPUSeconds         float64
	GiBSeconds          float64
	HibernateGiBSeconds float64
	SuspendGiBSeconds   float64
	BusyCPUSeconds      float64
	ExtraCommands       float64
}

// Add sums two usages.
func (u Usage) Add(v Usage) Usage {
	return Usage{
		VCPUSeconds:         u.VCPUSeconds + v.VCPUSeconds,
		GiBSeconds:          u.GiBSeconds + v.GiBSeconds,
		HibernateGiBSeconds: u.HibernateGiBSeconds + v.HibernateGiBSeconds,
		SuspendGiBSeconds:   u.SuspendGiBSeconds + v.SuspendGiBSeconds,
		BusyCPUSeconds:      u.BusyCPUSeconds + v.BusyCPUSeconds,
		ExtraCommands:       u.ExtraCommands + v.ExtraCommands,
	}
}

// Charge is a month's use priced in US cents, one figure per meter.
type Charge struct {
	VCPUCents      int64
	GiBCents       int64
	HibernateCents int64
	SuspendCents   int64
	BusyCPUCents   int64
	CommandCents   int64
	// PauseFreeCents is what the paused meters would have cost in a month
	// where pausing is free; they are 0 then.
	PauseFreeCents int64
}

// Total is every billed meter.
func (c Charge) Total() int64 {
	return c.VCPUCents + c.GiBCents + c.HibernateCents + c.SuspendCents + c.BusyCPUCents + c.CommandCents
}

// ByProduct splits a charge into the ledger's usage products.
func (c Charge) ByProduct() map[Product]int64 {
	return map[Product]int64{
		ProductSandHoldCompute:  c.VCPUCents + c.GiBCents + c.HibernateCents + c.SuspendCents,
		ProductSandHoldVaultCPU: c.BusyCPUCents,
		ProductSandHoldCommands: c.CommandCents,
	}
}

// cents rounds an amount of cents half away from zero, forgiving float
// noise of a millionth of a cent.
func cents(x float64) int64 { return int64(math.Round(math.Round(x*1e6) / 1e6)) }

// Price prices use at list price: each meter rounded to the cent once.
// Hourly rates are per second / 3600 and dollars are cents / 100, so cents
// = seconds × rate / 36.
func Price(u Usage, r Rates) Charge {
	return Charge{
		VCPUCents:      cents(u.VCPUSeconds * r.VCPUHourUSD / 36),
		GiBCents:       cents(u.GiBSeconds * r.GiBHourUSD / 36),
		HibernateCents: cents(u.HibernateGiBSeconds * r.HibernateGiBHourUSD / 36),
		SuspendCents:   cents(u.SuspendGiBSeconds * (r.SuspendGiBMonthUSD / HoursPerMonth) / 36),
		BusyCPUCents:   cents(u.BusyCPUSeconds * r.VaultBusyCPUHourUSD / 36),
		CommandCents:   cents(u.ExtraCommands * r.CommandFeePer1000USD / 10),
	}
}

// PriceMonth prices a month: the list price, with the paused meters free
// when the running use (vCPU and memory) stays at or under the free-pause
// line.
func PriceMonth(u Usage, r Rates) Charge {
	c := Price(u, r)
	if r.FreePauseBelowUSD > 0 && c.VCPUCents+c.GiBCents <= cents(r.FreePauseBelowUSD*100) {
		c.PauseFreeCents += c.HibernateCents + c.SuspendCents
		c.HibernateCents, c.SuspendCents = 0, 0
	}
	return c
}
