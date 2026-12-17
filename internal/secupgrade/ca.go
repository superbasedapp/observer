package secupgrade

import "bytes"

// CAVars are the machine's certificate authority settings a trial box
// keeps. Each names one PEM bundle file, which the box sees read-only: a
// machine behind a TLS-inspecting proxy reaches no registry without them
// (Go reads SSL_CERT_FILE, Node NODE_EXTRA_CA_CERTS, pip PIP_CERT and
// REQUESTS_CA_BUNDLE, git GIT_SSL_CAINFO, curl CURL_CA_BUNDLE).
var CAVars = []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "PIP_CERT", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"}

// MaxCABundleBytes caps one CA bundle read.
const MaxCABundleBytes = 8 << 20

// CertBundle reports a file that holds PEM certificates and no private key.
// Only such a file is shown in a box, so a variable that names a key file
// never puts the key in reach of the project's code.
func CertBundle(b []byte) bool {
	return bytes.Contains(b, []byte("-----BEGIN CERTIFICATE-----")) && !bytes.Contains(b, []byte("PRIVATE KEY"))
}
