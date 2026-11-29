// Package toolsearch is gwbench's T17 / cell D3 harness: MCP schema tokens
// per turn when a client sees a server's whole tool catalogue (catalogue mode
// `full`) against when it sees only two virtual tools and finds the rest on
// demand (mode `search`: search_tools and call_tool; mode `code`:
// search_tools and execute_code). Benchmark plan T17 and cell D3.
//
// Offline (no model, no network): a deterministic generator writes a
// 508-descriptor synthetic catalogue (testdata/catalog508.json; synthetic
// `<domain>_<verb>_<noun>` names and schemas, no vendor-copied schema, no
// real URL, no environment or company name), and Offline counts, at 10, 100,
// 500 and 508 tools, the tokens of the full catalogue, of the two virtual
// descriptors, and of the search_tools answers a scripted task trace
// returns. Live: Live measures the same bytes against a running dev MCP
// policy front (tools/list in each mode it is told about, and search_tools
// calls), with the bearer token read from a named environment variable and
// never printed.
//
// Token rule (tokenizer version sbo-bytes4-v1, the gateway's own): per tool,
// ceil(bytes/4) of the compact JSON of {name, description, inputSchema}
// (description omitted when empty, inputSchema compacted; title and
// annotations are client-side metadata and not counted), summed. A
// search_tools answer is ceil(bytes/4) of its text, the compact JSON
// {"tools":[{name, description, inputSchema, truncated}...]}.
//
// The search is a standalone reimplementation of the gateway's index
// (deterministic term scoring, name tie-break, k <= 20, an 8192-byte cap per
// hit). The gateway's own tests cross-check this package's fixture, golden
// token total, trace and virtual descriptors byte for byte (they skip where
// tools/gwbench is not in the tree).
//
// The schema-token number is labelled "first to publish on our own suite (not
// a beat)": it is never "better than" any vendor, whose suites are not ours.
// Task success and cost per success are designed (TASK_SUCCESS_DESIGN.md)
// and run later, when plan decision D-22 names a model and a budget; no
// model is called here.
//
// Imports nothing under this module's internal/ tree
// (TestGwbenchImportsNoInternalPackage).
package toolsearch
