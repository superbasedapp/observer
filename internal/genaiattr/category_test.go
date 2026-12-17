package genaiattr

import "testing"

// TestSpanCategory pins the category table, one row per instrumentation shape
// seen in the 2026-12-15 apps e2e run (stable and legacy semconv).
func TestSpanCategory(t *testing.T) {
	cases := []struct {
		name string
		keys []string
		want string
	}{
		{"flask server, legacy", []string{"http.method", "http.server_name", "http.scheme", "http.target", "http.route", "http.status_code", "net.host.port"}, SpanCategoryHTTPServer},
		{"node server, legacy", []string{"http.url", "http.target", "http.method", "net.host.name", "http.status_code"}, SpanCategoryHTTPServer},
		{"java server, stable", []string{"http.request.method", "url.path", "url.scheme", "http.route", "client.address", "http.response.status_code"}, SpanCategoryHTTPServer},
		{"go server, stable without route", []string{"http.request.method", "url.path", "server.address"}, SpanCategoryHTTPServer},
		{"a client that also names a path", []string{"http.request.method", "url.full", "url.path"}, SpanCategoryHTTPClient},
		{"requests client, legacy", []string{"http.method", "http.url", "http.status_code"}, SpanCategoryHTTPClient},
		{"node client, legacy", []string{"http.url", "http.target", "http.method", "net.peer.name"}, SpanCategoryHTTPClient},
		{"java client, stable", []string{"http.request.method", "url.full", "server.address", "http.response.status_code"}, SpanCategoryHTTPClient},
		{"bare http", []string{"http.method"}, SpanCategoryHTTP},
		{"sqlite3, legacy", []string{"db.system", "db.statement", "db.name"}, SpanCategoryDatabase},
		{"postgres, stable, with peer", []string{"db.system.name", "db.query.text", "server.address"}, SpanCategoryDatabase},
		{"grpc", []string{"rpc.system", "rpc.service", "rpc.method", "server.address"}, SpanCategoryRPC},
		{"kafka", []string{"messaging.system", "messaging.destination.name"}, SpanCategoryMessaging},
		{"keys are case and space blind", []string{" DB.System "}, SpanCategoryDatabase},
		{"an app's own keys", []string{"app.note", "shop.item"}, ""},
		{"no keys", nil, ""},
	}
	for _, c := range cases {
		if got := SpanCategory(c.keys); got != c.want {
			t.Errorf("%s: SpanCategory = %q, want %q", c.name, got, c.want)
		}
	}
}
