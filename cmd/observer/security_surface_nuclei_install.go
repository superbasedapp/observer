//go:build !sbo_omit_security && !sbo_omit_security_surface && !sbo_omit_security_dast && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

// security_surface_nuclei_install.go gives the Domains card the app scan's
// guided nuclei install (security_assess_box_nuclei_get.go): the same pinned
// release, the same download lane (sandbox.setup.net), the same checks, on
// the person's accept. A build without the app scan's box leaves the card
// with the command line's words.
func init() {
	surfaceNucleiDownload = downloadNuclei
	surfaceNucleiAcceptText = func() string {
		return nucleiDownloadWords() + " Nothing about your domains is sent. The Domains check runs it from this machine only against the hosts you proved you own and ticked, and only when you press Run."
	}
}
