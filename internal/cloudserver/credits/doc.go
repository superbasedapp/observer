// Package credits is the pure core of observer-cloud's usage credits and
// single billing (design docs/plans/credits-billing-design-2026-12-07.md,
// operator reference docs/credits-billing.md).
//
// It holds every decision as a table or a pure function, with no SQL, no
// HTTP and no clock of its own:
//
//   - the rating of SandHold usage (PriceMonth, the same
//     arithmetic SandHold meters with, pinned to the cent);
//   - the grant rules (Starter $10 with no card, Verified $80 in total once
//     a card is on file) and the grant-window write-off;
//   - the live decision a wallet's entitlement carries (Decide, an ordered
//     rule table) and the spend cap;
//   - the month close: credit first, then the card up to the spend cap, the
//     rest written off (Close);
//   - the sequence rule of numbered usage batches (SeqDecide);
//   - the merge of a ref onto another wallet (MergePlan);
//   - the request validators (net prefixes, top-up
//     bounds, the command fee, notice kinds, periods).
//
// Money is integer US cents everywhere. The store (store/credits*.go) is
// the only SQL; the API package is the only HTTP.
package credits
