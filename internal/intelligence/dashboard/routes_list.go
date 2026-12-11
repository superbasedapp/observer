package dashboard

import "sort"

// RegisteredRoutes returns every mux pattern this dashboard serves to the web
// UI, read from the one registration path (registerRoutes, the same reg()
// that records each route's Capability), sorted. ExtraRoutes passed in
// Options are included; the RemoteController's own pairing routes are not
// (they mount only on a remotely exposed bind and are device auth plumbing,
// not a page). The CLI-parity test (cmd/observer webparity_test.go) reads it
// so a route added without a CLI verb fails the build, never a hand list.
func (s *Server) RegisteredRoutes() []string {
	_, capMap, _ := s.registerRoutes(nil)
	out := make([]string, 0, len(capMap))
	for pattern := range capMap {
		out = append(out, pattern)
	}
	sort.Strings(out)
	return out
}
