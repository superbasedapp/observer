//go:build sbo_omit_security || sbo_omit_security_cloud

package main

import "github.com/marmutapp/superbased-observer/internal/dashapi"

// securityCloudDash is nil in a build without security.cloud: the Cloud
// card reads "not in this build".
func securityCloudDash(string) *dashapi.SecurityCloud { return nil }
