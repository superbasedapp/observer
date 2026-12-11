// Package modelfamily is the closed model_family normalizer: it maps a raw
// model id to one of a small, versioned family vocabulary so no long-tail
// model string leaves the seam that uses it. It is pure (stdlib only).
//
// It was internal/aggregate's modelfamily.go; it moved here (lane MP-L1E,
// T-715) because core code uses it too: the store's structural-insights
// facts and internal/routingcore's tiers. The aggregate rail that first
// owned it was retired in v1.49.1 (decisions log L-476); this package stays.
package modelfamily
