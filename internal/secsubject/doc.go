// Package secsubject is the pure core of findings about something that is
// not a repository (security gap closure plan, lane T0): a container image,
// a server, a cloud account or a domain. Such a thing is a subject: a kind,
// an id and a label. Its key ("host:<id>") is what a scan passes as
// secscan.Target.ProjectRoot, so its findings and runs live in the existing
// findings store under the key's hash, and no repository's commit check
// ever reads them (the check reads one repository's hash).
//
// The kinds are one table (kinds.go), so a new component (cloud posture,
// attack surface) plugs in by its row, with no change here. The one seam a
// component crosses is secsvc.RecordSubjectRun: it records the subject's
// name in the node-local sec_subjects table (internal/store/secsubjects.go,
// its one owner), records the run, and closes the subject's old findings
// only after a complete scan (Complete, Stale).
//
// Pure: no database/sql, net/http or fsnotify (imports_test.go).
package secsubject
