package main

import (
	"net"
	"slices"
	"strconv"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// guardNodePorts is the guard's answer to which TCP ports this node's own
// dashboard and proxy listen on (guard.Options.NodePorts; v1.49.2 lane
// GUARD round 5, review R4-S2): the configured proxy port, the dashboard
// address the configuration resolves to (OBSERVER_DASHBOARD_ADDR, then
// [dashboard] addr, then the default), the address this process's own
// dashboard noted, and every dashboard address recorded beside the node
// database (the daemon's dashboard-listen.json and each standalone
// `observer dashboard` record, whether or not its process is still alive:
// a stale record only adds a port the guard keeps, deny-biased). It is
// read each time it is asked, which is only once a line is a loopback
// write whose path the shell expands, so a dashboard started after the
// guard is still seen.
func guardNodePorts(cfg config.Config) func() []int {
	return func() []int {
		var ports []int
		add := func(p int) {
			if p > 0 && p <= 65535 && !slices.Contains(ports, p) {
				ports = append(ports, p)
			}
		}
		addAddr := func(addr string) {
			if _, ps, err := net.SplitHostPort(addr); err == nil {
				if p, err := strconv.Atoi(ps); err == nil {
					add(p)
				}
			}
		}
		add(cfg.Proxy.Port)
		addAddr(resolveDashboardAddr("", cfg.Dashboard.Addr, defaultDashboardAddr))
		addAddr(resolvedDashboardListen())
		if cfg.Observer.DBPath != "" {
			for _, a := range liveDashboardListenAddrs(cfg.Observer.DBPath, func(int) bool { return true }) {
				addAddr(a)
			}
		}
		return ports
	}
}
