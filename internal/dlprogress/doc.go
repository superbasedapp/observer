// Package dlprogress is the progress and cancel core of the Code security
// page's downloads (the scan engines and the vulnerability databases the
// Scanners tab starts): how many bytes arrived of how many, and a Cancel
// that stops the transfer.
//
// A Board holds one job per download id (opengrep, trivy, kics,
// osv-scanner, osv-db, os-db, trivy-db). Start opens a job and returns a
// context that carries the job's Sink and is cancelled by Cancel; the
// download either wraps its writer (Writer) or, where the bytes come
// through an HTTP client, the client wraps each response body (CountBody)
// with the Sink read from the request's context. The job ends with the
// download's error: nil is done, an error after a Cancel is cancelled,
// any other is failed. A job that ended stays readable until the next
// Start of its id, so the page can say it was cancelled or failed.
//
// Pure: no SQL, no HTTP, no fsnotify (pinned by imports_test.go). What a
// cancelled download leaves on disk is the caller's: every caller writes
// to a temporary file it removes on error and renames only after its
// checks, so a cancel leaves the earlier install as it was.
package dlprogress
