# Our own SandHold fixtures (not SandHold's contract)

These files are **ours**, written 2026-12-07 for the gateway model route
(SandHold phase 3, `docs/plans/sandhold-gateway-route-design-2026-12-07.md`).
SandHold's contract at `579aec2bc9` (`../contract/`) has no file for a
create-time `credentials` request. The shapes here are SandHold's as its
source at that commit states them, relayed by the lead on 2026-12-07; they
are not copied from SandHold and are not a SandHold contract.

Replace them with SandHold's official contract files when those land (asked
of the SandHold team, plan question O-12), and delete this directory. Until
then the gateway route stays off by default (beta, taken only when asked
for) and unverified against a real node (ledger SANDHOLD-GW-7).

Same layout as the contract files (`../contract/README.md`), with one more
key, `ours`, saying where the shape came from. `<placeholder>` is the
node's placeholder ("sandhold-ph-" + 32 hex); `<value>` is the credential
the test sends.
