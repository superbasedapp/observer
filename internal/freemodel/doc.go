// Package freemodel is the one rule for "this model id is FREE by its
// provider's own declaration", shared by the node cost engine
// (internal/intelligence/cost) and the AI gateway's price book
// (internal/aigateway/gwbook, gwcore) so the two never disagree on it (lane
// v149-gw-budget, item 4).
//
// The distinction it protects is free versus MISSING. A price table row of
// zeros is ambiguous: it can be a provider's free tier, or a row whose rates
// were never filled in (or are wrong). A missing price must stay unpriced
// (a USD cap then refuses or reserves conservatively); only a model the
// provider itself declares free may be priced at zero. Two strengths:
//
//   - Declared: the id follows a provider convention that makes it free
//     whatever any table says (OpenRouter's ":free" variants, its
//     "openrouter/free" router). A paid family row must never price these.
//   - Named: the id names itself free (Declared, or a "-free" suffix the
//     free-tier gateways use). It is free only when a table row for it also
//     quotes zero: the name confirms the zero, the zero alone proves nothing.
//
// Pure: no SQL, HTTP or filesystem.
package freemodel
