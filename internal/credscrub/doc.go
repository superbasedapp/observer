// Package credscrub is the ONE credential detector for tool-call arguments
// (lane AIGW-C; one owner, so no other lane keeps a second detector).
//
// Callers today: the org admin assistant's chat gate
// (internal/orgserver/chat, Call refuses a gateway-setup call whose arguments
// carry a credential, and a member's message is redacted before it is stored
// or sent) and both harness step recorders
// (internal/orgserver/insight and internal/orgserver/harness boundedArgs,
// which record a tool call's arguments through Scrubbed). It imports the
// standard library only, so a node-side package can use it too.
//
// The API is small:
//
//   - Find(v, mode) reports where the first credential in a decoded JSON
//     value is and which rule matched (Finding), never the value;
//   - HasCredential(s, field, mode) checks one string;
//   - Scrubbed(v, mode) returns a deep copy with every credential replaced
//     by Redacted, leaving v as it is (for a recorder);
//   - RedactInPlace(m, mode) does the same in place (for a refused call);
//   - RedactText(s, mode, marker) replaces each credential in free text (a
//     chat message) by marker and keeps the rest of the text;
//   - Strict applies every rule everywhere; Trace keeps id-like fields
//     readable under the ambiguous prefixless rules.
//
// What counts as a credential is a set of tables, walked top-down:
//
//   - a credential-shaped argument NAME (secret, api_key, token, ...): its
//     value is a credential whatever it is;
//   - a key-shaped TOKEN anywhere inside a string value: a known provider
//     prefix followed by a key-like body (sk-, AIza, gsk_, fw_, csk-, ...), an
//     AWS access key id, a JSON web token, a bearer value after "Bearer";
//   - in Strict mode, and in Trace mode outside an id-like field, a
//     prefixless key of an ambiguous shape (a 32-hex Azure key, a 40-character
//     AWS secret);
//   - a URL's userinfo password, and a URL query value under a credential
//     name (?key=, ?api_key=, ?sig=) or that is itself key-shaped;
//   - a string that is a JSON document, decoded and walked the same way.
//
// Pure: no database/sql, net/http or fsnotify (imports_test.go). The value of
// a detected credential is never returned, only where it was.
package credscrub
