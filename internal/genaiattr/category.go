package genaiattr

import "strings"

// A plain service's spans (an HTTP server, an HTTP client, a database call)
// carry no GenAI kind, so the mappers file them as chain steps and the trace
// view used to read "chain" for every one (lane L-497, finding AE-4).
// SpanCategory names such a span from its attribute KEYS (the semantic
// conventions' http.*, url.*, db.*, rpc.* and messaging.* families, current
// and legacy spellings), for display only: the stored kind vocabulary does
// not change. It reads keys, never values, so it works the same whether the
// gateway kept a value or only its hash.

// The span categories SpanCategory returns.
const (
	SpanCategoryHTTPServer = "http_server"
	SpanCategoryHTTPClient = "http_client"
	SpanCategoryHTTP       = "http"
	SpanCategoryDatabase   = "database"
	SpanCategoryRPC        = "rpc"
	SpanCategoryMessaging  = "messaging"
)

// categoryRule is one row of the category table: a span is in the category
// when it carries any of the exact keys or any key under one of the
// prefixes, and none of the unless keys.
type categoryRule struct {
	category string
	keys     []string
	prefixes []string
	unless   []string
}

// categoryRules is walked top-down; the first match wins. A database, queue
// or RPC call also names its peer (server.address), so those families come
// before the HTTP rows. A server span is told by what only the receiving
// side records: the route template, the server name, the calling client's
// address, the host it listens on, or a url.path with no full URL beside it
// (a client records the whole url.full instead). A client span names the URL
// it called or its peer.
// Anything else under http.* or url.* is HTTP of an unknown side.
var categoryRules = []categoryRule{
	{category: SpanCategoryDatabase, prefixes: []string{"db."}},
	{category: SpanCategoryMessaging, prefixes: []string{"messaging."}},
	{category: SpanCategoryRPC, prefixes: []string{"rpc."}},
	{category: SpanCategoryHTTPServer, keys: []string{"http.route", "http.server_name", "client.address", "http.client_ip", "net.host.name"}},
	{category: SpanCategoryHTTPServer, keys: []string{"url.path"}, unless: []string{"url.full", "http.url"}},
	{category: SpanCategoryHTTPClient, keys: []string{"url.full", "http.url", "net.peer.name", "server.address"}},
	{category: SpanCategoryHTTP, prefixes: []string{"http.", "url."}},
}

// SpanCategory returns the category a span's attribute keys put it in, ""
// when none: a span with no HTTP, database, RPC or messaging key.
func SpanCategory(keys []string) string {
	set := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		set[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	for _, r := range categoryRules {
		if hasAny(set, r.unless) {
			continue
		}
		for _, k := range r.keys {
			if _, ok := set[k]; ok {
				return r.category
			}
		}
		for _, p := range r.prefixes {
			for k := range set {
				if strings.HasPrefix(k, p) {
					return r.category
				}
			}
		}
	}
	return ""
}

// hasAny reports whether set holds any of keys.
func hasAny(set map[string]struct{}, keys []string) bool {
	for _, k := range keys {
		if _, ok := set[k]; ok {
			return true
		}
	}
	return false
}
