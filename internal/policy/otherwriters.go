package policy

import (
	"path"
	"strings"
)

// otherWriteTokens returns the write tokens of the writers V1492-GUARD-25
// lists that no other reader covers (v1.49.2 lane 3, the shortest
// deny-biased form): a clone, a release or package download, a container
// copy, the archive and compressed-file extractors, patch, the permission
// writers, PowerShell's archive and manifest writers, cmd's file
// replacers, and a copy whose source the shell expands. Each row reads the
// operand the tool writes; a directory whose names the guard cannot read is
// a deep write into it (writeInto).
func otherWriteTokens(cmd *Command) []pathToken {
	var out []pathToken
	pos := cmd.Positionals()
	if w := otherWriters[cmd.Base]; w != nil {
		out = w(cmd, pos)
	}
	if spec, ok := interpreterFor(cmd.Base); ok && spec.kind == "python" {
		// python -m zipfile -e ZIP DIR, python -m tarfile -e TAR DIR.
		args := cmd.Args()
		for i := 0; i+3 < len(args); i++ {
			if args[i] == "-m" && (args[i+1] == "zipfile" || args[i+1] == "tarfile") && (args[i+2] == "-e" || args[i+2] == "--extract") {
				d := "."
				if i+4 < len(args) {
					d = args[i+4]
				}
				out = append(out, extractInto(d))
			}
		}
	}
	if destBases[cmd.Base] && len(pos) >= 2 && expandedSource(cmd, pos[:len(pos)-1]) {
		// A copy whose source the shell expands writes a name the guard
		// cannot read into the destination folder (`cp "$F" ~/.claude/`).
		out = append(out, writeInto(pos[len(pos)-1], false))
	}
	return out
}

// otherWriters maps a command's base to its row of otherWriteTokens: the
// operands it writes.
var otherWriters = map[string]func(cmd *Command, pos []string) []pathToken{
	"git":                writesOfGit,
	"gh":                 writesOfGh,
	"pip":                writesOfPip,
	"pip3":               writesOfPip,
	"docker":             writesOfDocker,
	"podman":             writesOfDocker,
	"nerdctl":            writesOfDocker,
	"jar":                writesOfJar,
	"cabextract":         writesOfCabextract,
	"gunzip":             writesOfGunzip,
	"unxz":               writesOfGunzip,
	"unzstd":             writesOfGunzip,
	"bunzip2":            writesOfGunzip,
	"uncompress":         writesOfGunzip,
	"unlzma":             writesOfGunzip,
	"gzip":               writesOfGunzip,
	"xz":                 writesOfGunzip,
	"zstd":               writesOfGunzip,
	"bzip2":              writesOfGunzip,
	"lzma":               writesOfGunzip,
	"lz4":                writesOfGunzip,
	"patch":              writesOfPatch,
	"chmod":              writesOfChmod,
	"chattr":             writesOfChattr,
	"setfacl":            writesOfSetfacl,
	"icacls":             writesOfIcacls,
	"cacls":              writesOfIcacls,
	"replace":            writesOfReplace,
	"expand":             writesOfReplace,
	"extrac32":           writesOfReplace,
	"makecab":            writesOfReplace,
	"esentutl":           writesOfReplace,
	"compress-archive":   writesOfCompressArchive,
	"export-alias":       writesOfExportAlias,
	"new-modulemanifest": writesOfExportAlias,
	"export-formatdata":  writesOfExportAlias,
	"export-pssession":   writesOfExportAlias,
	"join-path":          writesOfJoinPath,
	"new-item":           writesOfNewItem,
}

// writesOfGit is otherWriteTokens' row for `git`.
func writesOfGit(cmd *Command, pos []string) (out []pathToken) {
	// git clone URL DIR writes the whole tree under DIR.
	if len(pos) >= 3 && pos[0] == "clone" {
		out = append(out, extractInto(pos[len(pos)-1]))
	}
	return out
}

// writesOfGh is otherWriteTokens' row for `gh`.
func writesOfGh(cmd *Command, pos []string) (out []pathToken) {
	if len(pos) >= 2 && pos[0] == "release" && pos[1] == "download" {
		if d, ok := cmd.FlagValue("-D", "--dir"); ok {
			out = append(out, writeInto(d, true))
		}
		if o, ok := cmd.FlagValue("-O", "--output"); ok && !stdStream(o) {
			out = append(out, writeTo(o))
		}
	}
	return out
}

// writesOfPip is otherWriteTokens' row for `pip`.
func writesOfPip(cmd *Command, pos []string) (out []pathToken) {
	if len(pos) >= 1 && pos[0] == "download" {
		if d, ok := cmd.FlagValue("-d", "--dest"); ok {
			out = append(out, writeInto(d, true))
		}
	}
	return out
}

// writesOfDocker is otherWriteTokens' row for `docker`.
func writesOfDocker(cmd *Command, pos []string) (out []pathToken) {
	// docker cp SRC DEST: a DEST with no container prefix is on the
	// host, a file or a folder the copy fills.
	if len(pos) >= 3 && pos[0] == "cp" {
		if d := pos[len(pos)-1]; !containerPath(d) {
			out = append(out, writeTo(d), writeInto(d, true))
		}
	}
	return out
}

// writesOfJar is otherWriteTokens' row for `jar`.
func writesOfJar(cmd *Command, pos []string) (out []pathToken) {
	if len(cmd.Argv) > 1 && strings.Contains(strings.TrimPrefix(cmd.Argv[1], "-"), "x") {
		out = append(out, extractInto("."))
	}
	return out
}

// writesOfCabextract is otherWriteTokens' row for `cabextract`.
func writesOfCabextract(cmd *Command, pos []string) (out []pathToken) {
	d, ok := cmd.FlagValue("-d", "--directory")
	if !ok {
		d = "."
	}
	out = append(out, extractInto(d))
	return out
}

// writesOfGunzip is otherWriteTokens' row for `gunzip`.
func writesOfGunzip(cmd *Command, pos []string) (out []pathToken) {
	// A compressor removes or replaces its operand; a decompressor
	// writes the operand's name without its suffix.
	for _, p := range pos {
		out = append(out, writeTo(p))
		if s := stripCompressedSuffix(p); s != p {
			out = append(out, writeTo(s))
		}
	}
	return out
}

// writesOfPatch is otherWriteTokens' row for `patch`.
func writesOfPatch(cmd *Command, pos []string) (out []pathToken) {
	for _, p := range pos {
		out = append(out, writeTo(p))
	}
	if o, ok := cmd.FlagValue("-o", "--output"); ok && !stdStream(o) {
		out = append(out, writeTo(o))
	}
	return out
}

// writesOfChmod is otherWriteTokens' row for `chmod`.
func writesOfChmod(cmd *Command, pos []string) (out []pathToken) {
	if len(pos) >= 2 && chmodTakesAccess(pos[0]) {
		for _, p := range pos[1:] {
			out = append(out, writeTo(p))
		}
	}
	return out
}

// writesOfChattr is otherWriteTokens' row for `chattr`.
func writesOfChattr(cmd *Command, pos []string) (out []pathToken) {
	if len(pos) >= 2 && (strings.HasPrefix(pos[0], "+") || strings.HasPrefix(pos[0], "=")) {
		for _, p := range pos[1:] {
			out = append(out, writeTo(p))
		}
	}
	return out
}

// writesOfSetfacl is otherWriteTokens' row for `setfacl`.
func writesOfSetfacl(cmd *Command, pos []string) (out []pathToken) {
	for _, p := range pos {
		out = append(out, writeTo(p))
	}
	return out
}

// writesOfIcacls is otherWriteTokens' row for `icacls`.
func writesOfIcacls(cmd *Command, pos []string) (out []pathToken) {
	if len(pos) >= 1 && aclChanges(cmd.Args()) {
		out = append(out, writeTo(pos[0]), writeInto(pos[0], true))
	}
	return out
}

// writesOfReplace is otherWriteTokens' row for `replace`.
func writesOfReplace(cmd *Command, pos []string) (out []pathToken) {
	// cmd's file replacers and cabinet tools: the destination is the
	// last operand (a folder for replace and extrac32 /L), esentutl's
	// /d value.
	if len(pos) >= 2 {
		d := pos[len(pos)-1]
		out = append(out, writeTo(d), writeInto(d, false))
	}
	args := cmd.Args()
	for i, a := range args {
		if v, ok := cutCmdSwitch(a, "/d", "/l"); ok {
			out = append(out, writeTo(v), writeInto(v, false))
		}
		if l := strings.ToLower(a); (l == "/l" || l == "/d") && i+1 < len(args) {
			out = append(out, writeTo(args[i+1]), writeInto(args[i+1], false))
		}
	}
	return out
}

// writesOfCompressArchive is otherWriteTokens' row for `compress-archive`.
func writesOfCompressArchive(cmd *Command, pos []string) (out []pathToken) {
	for _, v := range psParamValues(cmd, "destinationpath", 1) {
		out = append(out, writeTo(v))
	}
	return out
}

// writesOfExportAlias is otherWriteTokens' row for `export-alias`.
func writesOfExportAlias(cmd *Command, pos []string) (out []pathToken) {
	for _, v := range psParamValues(cmd, "path", 1) {
		out = append(out, writeTo(v))
	}
	for _, p := range pos {
		out = append(out, writeTo(p))
	}
	return out
}

// writesOfJoinPath is otherWriteTokens' row for `join-path`.
func writesOfJoinPath(cmd *Command, pos []string) (out []pathToken) {
	// A path Join-Path builds inside a writer cmdlet's argument
	// (`Set-Content (Join-Path $HOME '.claude\settings.json') x`) is
	// the file it writes; an assigned one is psVarAssign's.
	if j, ok := psJoinPathValue(cmd.Args()); ok && psInsideWriter(cmd) {
		out = append(out, writeTo(j))
	}
	return out
}

// writesOfNewItem is otherWriteTokens' row for `new-item`.
func writesOfNewItem(cmd *Command, pos []string) (out []pathToken) {
	// New-Item -Path DIR -Name FILE creates DIR\FILE.
	names := psParamValues(cmd, "name", 1)
	for _, d := range psParamValues(cmd, "path", 1) {
		for _, n := range names {
			out = append(out, writeTo(joinOut(d, n)))
		}
	}
	return out
}

// containerPath reports a docker cp operand naming a path inside a
// container (`name:/path`), not on the host. A Windows drive letter
// (`C:\x`) is a host path.
func containerPath(p string) bool {
	i := strings.IndexByte(p, ':')
	return i > 1 && !strings.ContainsAny(p[:i], `/\`)
}

// compressedSuffixes are the suffixes a decompressor takes off its operand.
var compressedSuffixes = []string{".gz", ".tgz", ".xz", ".txz", ".zst", ".bz2", ".tbz2", ".lzma", ".lz4", ".z", ".Z"}

// stripCompressedSuffix returns p without its compressed-file suffix.
func stripCompressedSuffix(p string) string {
	for _, s := range compressedSuffixes {
		if strings.HasSuffix(p, s) {
			return strings.TrimSuffix(p, s)
		}
	}
	return p
}

// chmodTakesAccess reports a chmod mode that removes the owner's read or
// write access (`000`, `400`, `a-w`, `u=x`): the file can no longer be
// read or changed by the program that keeps it. A mode that keeps the
// owner's read and write (`600`, `+x`, `go-rwx`) is not a write here.
func chmodTakesAccess(mode string) bool {
	if mode == "" {
		return false
	}
	if mode[0] >= '0' && mode[0] <= '7' {
		digits := strings.TrimLeft(mode, "0")
		if len(mode) > 3 && len(digits) >= 3 {
			digits = digits[len(digits)-3:]
		}
		if len(digits) < 3 {
			return true // owner digit 0
		}
		owner := digits[0] - '0'
		return owner&6 != 6
	}
	for _, clause := range strings.Split(mode, ",") {
		who, op, perms := clause, "", ""
		if i := strings.IndexAny(clause, "+-="); i >= 0 {
			who, op, perms = clause[:i], clause[i:i+1], clause[i+1:]
		}
		ownerToo := who == "" || strings.ContainsAny(who, "ua")
		if !ownerToo {
			continue
		}
		switch op {
		case "-":
			if strings.ContainsAny(perms, "rw") {
				return true
			}
		case "=":
			if !strings.Contains(perms, "r") || !strings.Contains(perms, "w") {
				return true
			}
		}
	}
	return false
}

// aclChanges reports an icacls or cacls line that changes access: a deny,
// a removal, a replace grant, an owner change, a reset or turning
// inheritance off.
func aclChanges(args []string) bool {
	for _, a := range args {
		l := strings.ToLower(a)
		for _, p := range []string{"/deny", "/remove", "/grant:r", "/setowner", "/reset", "/inheritance:r", "/inheritance:d", "/e", "/p", "/r"} {
			if l == p || strings.HasPrefix(l, p+":") || strings.HasPrefix(l, p+" ") {
				return true
			}
		}
	}
	return false
}

// cutCmdSwitch returns the value of a cmd switch given as `/d:value` or
// `/d value`'s inline form (the separate form is a positional and read as
// the last operand).
func cutCmdSwitch(a string, switches ...string) (string, bool) {
	l := strings.ToLower(a)
	for _, s := range switches {
		if v, ok := strings.CutPrefix(l, s+":"); ok && v != "" {
			return a[len(s)+1:], true
		}
	}
	return "", false
}

// expandedSource reports a copy source the shell expands or a substitution
// gave.
func expandedSource(cmd *Command, srcs []string) bool {
	if len(cmd.lostArgs) > 0 {
		return true
	}
	for _, s := range srcs {
		if strings.ContainsAny(s, "$`{") {
			return true
		}
	}
	return false
}

// psJoinPathValue returns the path a `Join-Path A B` call builds from its
// first two operands (`-Path`/`-ChildPath` names skipped), joined with a
// backslash.
func psJoinPathValue(args []string) (string, bool) {
	var parts []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		parts = append(parts, a)
		if len(parts) == 2 {
			return strings.TrimRight(parts[0], `/\`) + `\` + strings.TrimLeft(parts[1], `/\`), true
		}
	}
	return "", false
}

// psWriterCmdlets are the PowerShell cmdlets (and aliases) a computed path
// argument is the file of.
var psWriterCmdlets = setOf("set-content", "add-content", "out-file", "new-item", "ni", "copy-item", "cp", "copy", "cpi",
	"move-item", "mv", "move", "mi", "remove-item", "rm", "del", "ri", "erase", "rd", "rmdir", "clear-content", "clc",
	"rename-item", "ren", "rni", "export-csv", "export-clixml", "tee-object", "tee", "set-acl", "compress-archive", "expand-archive")

// psInsideWriter reports a unit nested in a substitution of a line that
// runs a PowerShell writer cmdlet (deny-biased: any writer on that line).
func psInsideWriter(cmd *Command) bool {
	if cmd.Dialect != DialectPowerShell || cmd.seq == nil || cmd.seq.parent == nil {
		return false
	}
	for _, st := range cmd.seq.parent.steps {
		if f := strings.Fields(st.raw); len(f) > 0 && psWriterCmdlets[strings.ToLower(f[0])] {
			return true
		}
	}
	return false
}

// expandedPrefixDir returns the folder a write operand names before the
// first expansion the shell performs in its last segment or above
// (`~/.claude/$N` gives `~/.claude`), and "" when the operand carries no
// expansion or none after a readable folder.
func expandedPrefixDir(text string, d Dialect) string {
	spans := shellExpansions(text, nil, d)
	if len(spans) == 0 {
		return ""
	}
	pre := text[:spans[0][0]]
	i := strings.LastIndexAny(pre, `/\`)
	switch {
	case i < 0:
		return ""
	case i == 0:
		return pre[:1]
	}
	return pre[:i]
}

// hasGlob reports a word carrying a shell glob character.
func hasGlob(w string) bool { return strings.ContainsAny(w, "*?[") }

// recursiveWriter reports a unit that writes or removes inside the folders
// its operands name: a move, or a recursive flag.
func recursiveWriter(cmd *Command) bool {
	return moveBases[cmd.Base] || cmd.HasShortFlag('r', 'R') || cmd.HasLongFlag("--recursive") || psSwitch(cmd, "recurse")
}

// psSwitch reports a PowerShell switch parameter given by any prefix of
// at least three letters (`-Rec`, `-Recurse`).
func psSwitch(cmd *Command, full string) bool {
	if cmd.Dialect != DialectPowerShell {
		return false
	}
	for _, a := range cmd.Args() {
		l := strings.ToLower(strings.TrimPrefix(a, "-"))
		if len(a) > 1 && a[0] == '-' && len(l) >= 3 && strings.HasPrefix(full, l) {
			return true
		}
	}
	return false
}

// globMeets reports a glob operand that can name a path of pats (and,
// deep, a folder above one): segment by segment, the operand's glob and
// the pattern's must be able to match one name.
func globMeets(ctx *MatchContext, p string, pats []pathPattern, deep bool) (string, bool) {
	forms := homePathFormSegs(ctx, p)
	for _, pat := range pats {
		ps := globSegs(pat.glob, true)
		lo := len(ps)
		if deep {
			lo = 1
		}
		for k := len(ps); k >= lo && k >= 1; k-- {
			prefix := ps[:k]
			if len(prefix) == 1 && prefix[0] == "**" {
				continue
			}
			for _, fs := range forms {
				if segsMayMeet(prefix, fs, false) {
					return "a glob that can name " + pat.desc, true
				}
			}
		}
	}
	return "", false
}

// segsMayMeet is matchSegs with globs on both sides. Right after a `**`
// (afterAny), the operand's segment must be literal: a pattern that may
// sit in any folder (`**/.claude/settings.json`) is met by a glob only
// below a folder the operand names (`rm .claude/*`), not by every glob
// in every folder (`rm *`).
func segsMayMeet(pat, segs []string, afterAny bool) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		if segsMayMeet(pat[1:], segs, true) {
			return true
		}
		return len(segs) > 0 && segsMayMeet(pat, segs[1:], true)
	}
	if len(segs) == 0 || (afterAny && hasGlob(segs[0])) || !segMayMeet(pat[0], segs[0]) {
		return false
	}
	return segsMayMeet(pat[1:], segs[1:], false)
}

// segMayMeet reports two path segments, either a glob, that can match one
// name. A shell glob does not match a leading dot unless it spells one.
// Two globs meet when their literal starts and ends agree (deny-biased).
func segMayMeet(a, b string) bool {
	ga, gb := hasGlob(a), hasGlob(b)
	switch {
	case !ga && !gb:
		return strings.EqualFold(a, b)
	case ga && !gb:
		return globNameMatch(a, b)
	case !ga && gb:
		return globNameMatch(b, a)
	}
	if strings.HasPrefix(a, ".") != strings.HasPrefix(b, ".") && !strings.HasPrefix(a, "*") && !strings.HasPrefix(b, "*") {
		return false
	}
	pa, pb := literalHead(a), literalHead(b)
	if !strings.HasPrefix(pa, pb) && !strings.HasPrefix(pb, pa) {
		return false
	}
	sa, sb := literalTail(a), literalTail(b)
	return strings.HasSuffix(sa, sb) || strings.HasSuffix(sb, sa)
}

// globNameMatch is path.Match without case and with the shell's leading
// dot rule (a malformed glob matches, deny-biased).
func globNameMatch(glob, name string) bool {
	if strings.HasPrefix(name, ".") && !strings.HasPrefix(glob, ".") {
		return false
	}
	ok, err := path.Match(strings.ToLower(glob), strings.ToLower(name))
	return ok || err != nil
}

// literalHead and literalTail are a glob's text before its first and after
// its last glob character, lowered.
func literalHead(g string) string {
	if i := strings.IndexAny(g, "*?["); i >= 0 {
		return strings.ToLower(g[:i])
	}
	return strings.ToLower(g)
}

func literalTail(g string) string {
	if i := strings.LastIndexAny(g, "*?]"); i >= 0 {
		return strings.ToLower(g[i+1:])
	}
	return strings.ToLower(g)
}
