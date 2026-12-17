// Package seccloud is the pure core of cloud posture checks (component
// security.cloud, security gap closure plan lane C2): it reads the settings
// of the customer's own cloud accounts with the customer's own Prowler and
// turns Prowler's OCSF results into findings about a cloud account subject
// (secsubject.KindCloud).
//
// Observer never installs Prowler, never reads a cloud key and never asks
// for one. An account is registered once, by a person, with an accept that
// names it; a scan then passes Prowler only the account's profile name (AWS)
// or the subscription or project id the person's own Azure CLI or Google
// Cloud login already reaches. The argument list is built from a fixed table
// and checked against it (CheckArgs): Prowler's fix, upload, notification and
// secret-validation options are never passed, and the checks that download
// code, user data or logs to look for secrets in them are always excluded.
//
// Read refuses a results file that holds a row of another account or
// another cloud than the registered one, so a person cannot fill an
// account's findings with somebody else's results. A check that ran and
// returned rows closes the account's older findings of that check only; a
// check that returned nothing (nothing of that kind exists, or the role
// could not read it) and a check Prowler marks manual are "not checked",
// never clean.
//
// No database, network, process or file access: the cmd layer runs Prowler
// through the shared hardened runner (internal/extrun) and records the
// result through secsvc.RecordSubjectRun. Pinned by imports_test.go.
package seccloud
