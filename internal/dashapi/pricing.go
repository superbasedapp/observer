package dashapi

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/pricingposture"
)

// PricingService is the dashboard's seam onto where this machine's prices come
// from (lane L-495 part 5): cmd wires the one boundary that resolves the
// machine's pricing facts (machinePricingPosture) and the one price-list check
// `observer pricing sync` runs. Nil = not wired: the Settings > Pricing card
// shows no source line and the Check now route answers 501.
type PricingService interface {
	// Posture is where prices come from now, and any warning.
	Posture(ctx context.Context) pricingposture.Posture
	// CheckNow checks the public price list once and returns the plain
	// outcome. Only meaningful where Posture says CanCheckNow.
	CheckNow(ctx context.Context) (string, error)
}
