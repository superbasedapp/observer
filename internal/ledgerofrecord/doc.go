// Package ledgerofrecord is the one rule that says which ledger records a
// turn's spend for an organization budget cap, so a developer behind both the
// org's AI gateway and the node's budget rail spends one allowance, not two
// (AI gateway programme lane W2-LEDGER, gap row A23).
//
// THE DEFECT IT CLOSES. A budget row an admin authors reaches two
// chokepoints. The AI gateway projects it into gw_budget_cap and reserves every
// gateway request against gw_reservation. The node budget rail
// (GET /api/agent/budget, internal/orgcontract/budgetpolicy.go) delivers the
// same cap to the developer's node, which enforces it against the node's own
// tally of what that node captured (store.GuardBudgetSpendPriced). Before this
// package the two counted separately: the gateway knew nothing of the node's
// direct spend and the node knew nothing of gateway spend that never crossed
// its proxy, so a developer could spend the cap on each path, about twice the
// allowance.
//
// THE RULE (Decide, an ordered table walked top-down, one test per row):
//
//  1. A turn that went through the org's AI gateway is recorded by the
//     gateway ledger, for every cap the gateway enforces.
//  2. A cap the gateway does not enforce (its period has no gateway window,
//     or it is not projected into gw_budget_cap) is checked by the node over
//     every turn the node captured, as before.
//  3. A turn the node proxy served directly is recorded by the node.
//  4. A turn whose path is unknown (a transcript row with no proxy twin) is
//     counted by the node, the conservative side, and reported unclassified.
//
// Each path then enforces the WHOLE cap against both tallies (ComposeNode,
// ComposeGateway): the node excludes the gateway-recorded turns from its own
// tally and adds the gateway's committed amount carried on the signed rail
// body; the gateway adds the member's node-recorded spend, materialized off
// the request path, as a committed offset. Each side sees the other with a
// delay (StalenessBound), and the overshoot across both paths is at most what
// one path can spend within that delay.
//
// Pure: no database/sql, net/http or fsnotify (imports_test.go). The store,
// the rail handler and the guard call in with plain values.
package ledgerofrecord
