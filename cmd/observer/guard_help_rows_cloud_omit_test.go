//go:build sbo_omit_cloud_intelligence

package main

// addCloudGuardHelpTargets adds nothing: a build without cloud intelligence
// has no cloud account verbs.
func addCloudGuardHelpTargets(func(path, need []string)) {}
