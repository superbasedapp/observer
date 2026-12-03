package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/connectflow"
)

// renewServeConfig reads SBCI_DEVICE_RENEW_IDLE, the browser-connected
// sign-in renewal's idle limit (POST /v1/auth/renew; docs/security.md
// CLOUD-RENEW-1):
//
//	unset             connectflow.DefaultRenewIdle (30 days)
//	a Go duration     that limit, from 1h up to connectflow.MaxRenewIdle (90 days)
//	off               renewal turned off (the incident switch)
//
// Anything else refuses to start: a typo must not silently become the
// default, or a limit longer than the ruled maximum.
func renewServeConfig(getenv func(string) string) (idle time.Duration, off bool, err error) {
	raw := strings.TrimSpace(getenv("SBCI_DEVICE_RENEW_IDLE"))
	switch raw {
	case "":
		return connectflow.DefaultRenewIdle, false, nil
	case "off":
		return 0, true, nil
	}
	d, perr := time.ParseDuration(raw)
	if perr != nil || d < time.Hour || d > connectflow.MaxRenewIdle {
		return 0, false, fmt.Errorf("observer-cloud: SBCI_DEVICE_RENEW_IDLE=%q must be \"off\" or a duration from 1h to %s; refusing to start", raw, connectflow.MaxRenewIdle)
	}
	return d, false, nil
}
