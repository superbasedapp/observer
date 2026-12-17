//go:build sbo_omit_security

package dashboard

import "net/http"

// security_upgrade_omit.go: without the security module the "Try this
// upgrade" routes answer 404 component_not_installed.

func (s *Server) handleSecurityUpgradePlan(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityUpgradeRun(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityUpgradeTrial(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityUpgradeTrials(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

// securityUpgradeHeld adds nothing: the run route answers 404 here.
func (s *Server) securityUpgradeHeld(_ *http.Request, _ []byte) heldExtra {
	return heldExtra{}
}

func (s *Server) handleSecurityUpgradeLookup(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

// securityUpgradeLookupHeld adds nothing: the lookup route answers 404 here.
func (s *Server) securityUpgradeLookupHeld(_ *http.Request, _ []byte) heldExtra {
	return heldExtra{}
}

func (s *Server) handleSecurityUpgradeResult(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityUpgradeResultBranch(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityUpgradeResultApply(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityUpgradeResultForget(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityUpgradeResultPR(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}
