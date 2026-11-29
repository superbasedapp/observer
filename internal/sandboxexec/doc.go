// Package sandboxexec is the code executor of MCP code mode (lane
// W3-CODEMODE, AI gateway competitive build-out wave 3): the pure core that
// decides WHERE code may run and books every execution through contract XL-1.
//
// What it owns:
//
//   - the XL-1 consumer interface (C3-3): Recorder and NopRecorder, and the
//     closed resource vocabulary (C3-4). W3-EXECLEDGER's *execledger.Recorder
//     implements the same method set; neither package imports the other.
//   - the plan decision D-14 allow table over backend capability facts
//     (local and org-self-hosted backends only; never a vendor-hosted or a
//     planned row), the executor table (which allowed backend has an
//     executor) and the availability table (pooled tenancy, switched off, no
//     allowed backend with an executor, no runtime, a failed readiness run)
//     that answers code_mode_unavailable.
//   - Readiness: one trivial program per configured runtime on the chosen
//     backend at build time, booked nowhere; its failure is the last
//     availability row.
//   - Service.Execute: validate, Begin, then the executor (with a
//     max_tool_calls wrapper around the Tools callback), then Finish
//     (always once Begin succeeded, idempotent on the exec id). What the
//     Recorder grants is clamped to want: it may lower a limit, never raise
//     one, and a granted limit of 0 runs nothing.
//
// What it does not own: the backends' own facts (the cmd layer builds
// BackendFacts from internal/sandboxbackend; this package imports neither
// that node component nor internal/isolation), the nested tool calls (the
// MCP policy front decides each one through the PDP and audits it before the
// hop; the executor only carries the frame), and any network: an execution
// has no network namespace. The Linux one-shot executor lives in the local
// subpackage.
//
// Pure: no database/sql, net/http or fsnotify (imports_test.go).
package sandboxexec
