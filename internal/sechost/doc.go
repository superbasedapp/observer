// Package sechost is the pure core of the host scan (component
// security.scan.host, security gap closure plan lane C1): the check of the
// SSH alias a person names, the one fixed read-only command a host runs to
// hand over its package databases (built from internal/secimage's
// allow-list, so the host scan and the image reader read the same files),
// the reading of that command's output (a short header, then a tar of the
// allow-listed files) into a secimage.Sink, and a host's stable identity.
//
// No process is run here and nothing touches the network: cmd/observer runs
// the person's own ssh with RemoteCommand and hands its output to Read.
// Pinned by imports_test.go.
package sechost
