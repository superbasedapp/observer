//go:build sbo_omit_security

package dashboard

import "net/http"

// security_triage_omit.go: without the security module the sorting card's
// routes answer compiled out.

func (s *Server) handleSecurityTriage(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security.feedback")
}

func (s *Server) handleSecurityTriageAccept(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security.feedback")
}

func (s *Server) handleSecurityTriageRevoke(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security.feedback")
}

func (s *Server) handleSecurityTriageStop(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security.feedback")
}

func (s *Server) handleSecurityTriageRun(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security.feedback")
}
