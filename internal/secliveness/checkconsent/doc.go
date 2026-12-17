// Package checkconsent is the signed record of a person's one-time accept
// of the secret check (component security.secret-check), one record per
// issuer: what is sent and to whom (secliveness.AcceptText). Accepting one
// issuer never lets a check send a key to another. Each record is MACed
// under the node's posture key, so a file an agent writes does not read as
// accepted; R-165 keeps an agent from running the accept verb or its route.
package checkconsent
