package main

// effectiveProxyPort is the one rule for the proxy port a daemon binds: the
// `--port` override when set, else [proxy].port. buildProxy (proxy.go) binds it
// and returns the address it bound. The dashboard does not apply this rule a
// second time: start.go reads the port of that bound address (proxyPortFromAddr,
// then llmrtProxyPort for the LLM red team), so a [proxy].port change after the
// bind cannot make the dashboard report a port the proxy does not hold (U-05).
// A build without capture.proxy (proxy_omit.go) binds nothing and applies the same
// override rule inline. It lives in an untagged file so the rule is pinned in
// every build.
func effectiveProxyPort(configured, override int) int {
	if override > 0 {
		return override
	}
	return configured
}

// llmrtProxyPort is the one rule for the proxy port the LLM red team's app lane
// target may name. boundPort is the port of the address buildProxy returned
// (proxyPortFromAddr of the very address the proxy loop listens on, not a re-read
// of [proxy].port, which a config save can move after the proxy bound; 0 when
// that address has no usable port). The answer is that port while the proxy loop
// is on, and 0 when nothing binds it: the loop is off in this image or the port
// is not usable. The core refuses a plan for port 0 ("proxy port is not known"),
// so the red team fails closed instead of aiming its attack set at whatever else
// listens on a port the daemon does not own. It lives in an untagged file because
// start.go calls it in every build.
func llmrtProxyPort(proxyLoopOn bool, boundPort int) int {
	if !proxyLoopOn || boundPort < 1 || boundPort > 65535 {
		return 0
	}
	return boundPort
}
