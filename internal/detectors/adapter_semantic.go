package detectors

// adapter_semantic.go is the semantic similarity row (gap row N6): the
// segment's embedding against the organization's own examples, through the
// organization's own embeddings (contract E-1, an embeddings model behind
// one of its gateway upstreams). The row builds no HTTP request:
// detectorsnet runs it through the Embedder, BestMatch and SemanticVerdict.
//
// Unit: one embeddings call per segment (UnitCall). The Embedder contract
// returns the vector only, with no usage, so tokens cannot be counted
// honestly here.

var rowSemantic = Adapter{
	Kind:             KindSemantic,
	Transport:        TransportEmbedder,
	Sign:             SignNone,
	Unit:             UnitCall,
	DefaultTimeout:   defaultVendorTimeout,
	DefaultThreshold: DefaultSemanticThreshold,
	// No byte limit beyond MaxInputBytes: the embeddings model behind the
	// upstream owns its input limit, and an input it refuses is an error.
	MaxSegmentBytes: 0,
	Caps:            Capabilities{Scores: true, Categories: true, Content: true},
	Recipient:       "The embeddings model behind the gateway upstream you choose",
	Fields:          []string{"upstream_id", "model", "threshold"},
	Validate:        validateUpstream,
}
