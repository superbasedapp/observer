package policy

// ExportedEnv lists the NAME=value pairs a command unit sets for the
// commands after it in the same line, or for every later process of the
// user: `export`, `declare -x`, cmd's `set`, `setx`, PowerShell's
// `$env:NAME = value`, the env: drive cmdlets (`Set-Item env:NAME v`) and
// `[Environment]::SetEnvironmentVariable`. It is the one reader of those
// shapes (exportAssignments, psEnvAssignment) for packages outside policy
// (the install gate, internal/secfeed), so they are never copied.
func ExportedEnv(cmd *Command) []string {
	if cmd == nil {
		return nil
	}
	as := exportAssignments(cmd)
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.name+"="+a.value)
	}
	return out
}

// PrefixAssignment reads w the way bash reads a word before a command:
// NAME=value, or NAME+=value (appends: value goes after NAME's current
// value). subscripted marks `NAME[sub]=value`, which bash refuses as a
// prefix assignment ("not a valid identifier") and then runs the command
// after it all the same; name is then the bare NAME. ok is false for a word
// that is not an assignment, which is the command. It is the one reader of
// that shape (splitEnvAssign) for packages outside policy (cmd/observer's
// `observer run`), so the guard and the command it judges read a line's
// leading words the same way.
func PrefixAssignment(w string) (name, value string, appends, subscripted, ok bool) {
	name, value, appends, ok = splitEnvAssign(w)
	if !ok {
		return "", "", false, false, false
	}
	return name, value, appends, len(w) > len(name) && w[len(name)] == '[', true
}

// CanonicalAssignment returns an assignment word as the NAME=value pair it
// sets, NAME+=value written NAME=${NAME}value (canonicalAssign), and a word
// that is not one unchanged. It is the one spelling of an assignment for
// packages outside policy (internal/secfeed reads `declare` and `export`
// words with it), so a `+=` word names NAME there as it does here.
func CanonicalAssignment(w string) string {
	return canonicalAssign(w)
}
