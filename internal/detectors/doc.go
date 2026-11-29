// Package detectors is the pure core of the AI gateway's external detectors
// (AI gateway competitive build-out, lane W2-EXTDET; gap rows B16, N3, N6,
// the B9 PHI model tier and the Bedrock part of N5).
//
// An external detector is a check the org server cannot run on its own: a
// vendor classifier (Bedrock ApplyGuardrail, Azure AI Content Safety, Azure
// AI Language PII in the health domain, OpenAI moderation), a guard model the
// organization runs behind one of its own gateway upstreams (Llama Guard,
// Prompt Guard, a PHI-extraction prompt), a webhook the organization runs
// (the generic detector webhook, and the custom hook of gap row N3, which may
// also transform the text), or a semantic similarity check against examples
// the organization wrote, through its own embeddings (N6).
//
// This package holds what can be decided without I/O:
//
//   - the adapter table (Adapters): one row per Kind, with its request
//     builder, its response parser, the pricing unit it reports, its default
//     timeout, its transport class and its capabilities. Every decision about
//     a vendor is a row, never a branch on a vendor name;
//   - the configuration shape of one detector (Config) and its validation;
//   - the verdict rule (Hits): which findings of a verdict count, by score
//     threshold and category;
//   - the fail-mode table (OnFailure): what a timeout or error does under a
//     closed or open fail mode;
//   - the semantic check's math over a bounded in-process example set;
//   - the custom hook's request signature (HookSignature);
//   - the per-org, per-adapter cost line (Meter), which never invents a
//     price: a unit no price book prices shows as unpriced.
//
// The network side (internal/detectors/detectorsnet) sends the requests this
// package builds, applies the credential at send time and reads the bounded
// response. This package never sees a credential: a Request names how it is
// to be signed (SignKind), and only detectorsnet holds the key.
//
// No content is persisted here or by the network side. Segments go out to the
// detector the organization configured, and only findings (category, score,
// offsets) come back into the engine.
package detectors
