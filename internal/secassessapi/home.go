package secassessapi

// Where an account's token is kept, as a closed value. The words for it have one
// owner, here: the run record, the report, the plan and the held card all print
// them, so a machine with no keychain (WSL, a bare Linux box, a server) never
// reads "held in the keychain" about a token that sits in a file.
const (
	// HomeKeychain: the OS keychain holds the token.
	HomeKeychain = "keychain"
	// HomeFile: an owner-only file (mode 0600, in a 0700 folder) under Observer's
	// own data folder holds the token, because the machine has no usable keychain.
	HomeFile = "file"
)

// Homes lists the closed values, in the order the web table lists them.
func Homes() []string { return []string{HomeKeychain, HomeFile} }

// HomeOf maps the name a credential store gives its backend ("keychain", "file")
// to a home; any other name ("memory", "unavailable", "") is "" (not known), so
// nothing is said about a place the token may not be in.
func HomeOf(backend string) string {
	switch backend {
	case HomeKeychain:
		return HomeKeychain
	case HomeFile:
		return HomeFile
	}
	return ""
}

// ValidHome returns home when it is one of the closed values, else "".
func ValidHome(home string) string { return HomeOf(home) }

// HomeWords is what a record, a report or a card says about where a token is:
// nothing of its value, only the place. An unknown home says only that it is not
// in this record.
func HomeWords(home string) string {
	switch home {
	case HomeKeychain:
		return "token held in the system keychain"
	case HomeFile:
		return "token held in an owner-only file in Observer's data folder"
	}
	return "token held outside this record"
}

// HomeWhere is the place alone, for a sentence that already says "token", as in
// "Each token is held ...".
func HomeWhere(home string) string {
	switch home {
	case HomeKeychain:
		return "in the system keychain"
	case HomeFile:
		return "in an owner-only file in Observer's data folder"
	}
	return "outside this record"
}
