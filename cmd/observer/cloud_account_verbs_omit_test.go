//go:build sbo_omit_cloud_intelligence

package main

// cloudAccountGuardLines is empty in a build without cloud intelligence: it
// has no account verbs.
func cloudAccountGuardLines() map[string]bool { return nil }
