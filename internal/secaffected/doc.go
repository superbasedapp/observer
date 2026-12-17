// Package secaffected owns the affected-functions feed format (security gap
// closure plan section 3, lane S6): for one npm or PyPI advisory, the public
// functions of the package through which an application reaches the flaw,
// or the reason no such list could be made.
//
// A record's list uses the shape PyPI advisories have begun to carry in OSV
// (affected[].ecosystem_specific.imports): one entry per attribute, each
// with the modules it is reached from. For npm a module is an import
// specifier (the package name, or a subpath such as "lodash/merge"), and a
// method is a dotted attribute ("URI.parse").
//
// The feed only ranks findings. A record never hides one: a dependency
// finding whose app imports the package and calls none of the listed
// functions is shown as "imported, no call found", never as "not
// affected", and a record whose outcome is not a list says only that no
// specific list exists.
//
// The package also owns the reviewer seam's files: the packet a reviewer
// reads and the verdict it writes, and the rule table that turns two
// independent verdicts (and a third on disagreement) into one outcome.
//
// It is pure: bytes in, decisions out. The pipeline that fetches advisories
// and archives and writes the files is scripts/affectedfn; the signed
// publish is scripts/vendorsign's affectedfn verb (content kind
// security.affected_functions); the matcher that reads the feed on a node is
// wave 3.
package secaffected
