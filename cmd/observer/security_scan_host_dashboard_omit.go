//go:build sbo_omit_security || sbo_omit_security_deps || sbo_omit_security_scan_scalibr || sbo_omit_security_scan_os || sbo_omit_security_scan_host

package main

import "github.com/marmutapp/superbased-observer/internal/dashapi"

// securityHostsDash is nil in a build without security.scan.host: the Hosts
// card reads "not in this build".
func securityHostsDash(string) *dashapi.SecurityHosts { return nil }
