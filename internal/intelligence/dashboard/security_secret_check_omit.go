//go:build sbo_omit_security

package dashboard

import "net/http"

// security_secret_check_omit.go: the secret check's routes refuse when
// security is not in this build.

func (s *Server) handleSecuritySecretCheck(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecuritySecretCheckAccept(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecuritySecretCheckRun(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}
