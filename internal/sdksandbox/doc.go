// Package sdksandbox is the pure core of sandboxes for your AI apps
// (component apps.sandbox, docs/sdk-sandbox.md; ledger rows SDKSBX-1 to
// SDKSBX-7 in docs/security.md): an app holding a person-minted app token
// (internal/sdkapptoken) creates a box on a sandbox backend through this
// machine's node, writes files into it, runs commands or code in it with the
// output streamed back, reads files out, extends its lifetime and deletes it.
//
// The API is backend-neutral (sdk/contract/sandbox-cases.json): a box is
// named by an id, a profile by its name, isolation by the sandbox
// vocabulary's classes, and the network as none or internet. Which backend
// holds the boxes is a capability of the sandbox registry
// (sandboxbackend.Capability.AppBoxes), picked by PickBackend, never by a
// backend's name.
//
// What this package owns (tables, no I/O):
//
//   - the wire shapes of the node routes /api/sdk/sandbox/*, and the refusal
//     envelope: a closed code and one plain sentence;
//   - the backend pick (an ordered rule table over the registry's rows);
//   - request bounds: profile and run id shapes, the network words (none by
//     default), file paths inside the box's workspace (no absolute path, no
//     ..), file counts and sizes, argv and code sizes, the runtimes;
//   - the box lifetime (owner ruling 2026-12-07, the same as a SandHold
//     terminal box): a box starts with the default lifetime (15 minutes) and
//     the app extends it, never past the cap counted from its create (24
//     hours by default);
//   - the per-app quota: boxes at once, runs per minute and box-minutes per
//     day, each refusal a plain sentence;
//   - the isolation floor: the strongest of what the app asks, this
//     machine's floor and the organization's;
//   - the labels every box carries (the app and the run), which the
//     leftover list and the sweep read.
//
// Pure: no SQL, HTTP, clock or file reads (imports_test.go).
package sdksandbox
