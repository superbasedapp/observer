package telemetry

// Test-only exports for the external test package (telemetry_test), whose
// database-backed tests import internal/store and so cannot live inside
// package telemetry (internal/store implements this package's Store seam).
var (
	ClassificationFor = classificationFor
	PurposeFor        = purposeFor
	MeasureLen        = measureLen
	ModelFamily       = modelFamily
)

// MaxUncompressedSend is maxUncompressedSend, for the external tests.
const MaxUncompressedSend = maxUncompressedSend
