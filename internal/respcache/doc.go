// Package respcache is the AI gateway's response cache core (lane W2-CACHE
// of the AI gateway competitive build-out, gap rows F1 and F2): the cache
// policy and its validation, the cache key (review F-15), the rules that
// decide whether an answer may be stored, the semantic tier's similarity
// match and its bounded in-process index, and the Service that runs a
// lookup and a store over injected I/O.
//
// The key is fixed by review F-15 and is not open to relaxation:
//
//	org + app key + verified end user (where one exists) + model
//	    + policy hash + normalized request
//
// plus the answer-changing request headers the gateway forwards to the
// upstream (anthropic-beta, anthropic-version; W2M-61 ruling SQ-3). An
// entry is served only while it is younger than the TTL of the policy in
// force at the lookup, so shortening a TTL also shortens what is already
// stored (W2M-60 D4). The store's expired rows are deleted by a periodic
// sweep that runs whether or not the cache is switched on (gwstore's
// SweepExpiredCache, W2M-60 D3), as well as on each write.
//
// A request with no verified end user is cached per app key and never
// shared across keys: a shared namespace (opt-in per service) is used only
// for a verified end user. The digest is an HMAC under a per-org,
// per-policy salt the store keeps sealed, so a stored key hash is no
// confirmation oracle for a guessed prompt.
//
// Everything here is OFF by default (operator decision D-6: a cache that
// stores content needs the processor terms). A Policy whose Mode is off,
// the zero value, never reads or writes a body. The semantic tier
// (operator decision D-27) runs only through an injected Embedder and keeps
// its vectors in a bounded in-process index, never in the database.
//
// The package is pure: no database/sql, net/http or fsnotify
// (imports_test.go). The store, the sealer, the pricer and the embedder are
// interfaces the caller injects (internal/aigateway/gwext's cache
// extension).
package respcache
