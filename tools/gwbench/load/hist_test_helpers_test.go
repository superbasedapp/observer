package load

import "github.com/marmutapp/superbased-observer/tools/gwbench/stats"

type histogram = stats.Histogram

func newHistogram() *histogram { return stats.NewHistogram() }
