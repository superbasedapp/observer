//go:build sbo_omit_security

package dashboard

import "net/http"

// security_cloud_omit.go: the Cloud card's routes refuse when security is
// not in this build.

func (s *Server) handleSecurityCloud(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityCloudRegister(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityCloudRemove(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityCloudScan(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityCloudImport(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityCloudProwler(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityCloudProwlerInstall(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}

func (s *Server) handleSecurityFixTerminal(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security")
}
