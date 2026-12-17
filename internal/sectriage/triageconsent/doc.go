// Package triageconsent is the signed record of a person's accept to sort
// Code security findings with a model (lane S4, ledger TRIAGE-1). Sorting
// sends code, which no other Code security feature does, so it has its own
// accept, and the accept names the model and the address the code goes to:
// a record for another model or another address reads not accepted.
//
// The record is MAC'd under the node's posture key (the DAST accept's
// pattern, internal/secdast/dastconsent), written 0600 in the security
// directory; guard rule R-165 denies an agent the file, the verb and the
// routes.
package triageconsent
