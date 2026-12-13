package policy

import "strings"

// COPIES, MOVES AND LINKS INTO A FOLDER (V1492-GUARD-52; the lead's ruling
// on review P10, v1.49.2 lane GUARD round 7).
//
// `cp settings.json ~/.claude/` writes `~/.claude/settings.json`, and so do
// `cp -t ~/.claude settings.json`, `install -t ~/.claude settings.json`,
// `rsync settings.json ~/.claude/`, `mv settings.json ~/.claude/`, `ln -s
// /tmp/settings.json ~/.claude/`, PowerShell's `Copy-Item settings.json
// "$HOME\.claude"` and cmd's `copy settings.json %USERPROFILE%\.claude\`.
// The write rows read the destination word only, so the file the copy puts
// inside it was never judged. Each source's name is joined to the
// destination and judged as a written path too (deny-biased: the
// destination is read as a folder whether or not it is one, and a path
// inside a file is a path no row protects):
//
//   - a source with a name writes that name in the folder; a recursive
//     copy (cp -r/-R/-a, rsync -r/-a, Copy-Item -Recurse) and every move
//     may write a folder of that name, read at any depth (`cp -r .claude
//     ~/` writes ~/.claude/settings.json);
//   - a source whose contents are copied (`dir/.`, rsync's `dir/`, cp
//     -T) writes names the guard cannot read into the destination, a
//     folder token (writeInto), deep for a recursive copy;
//   - a glob or an expansion as the source name stays V1492-GUARD-51 and
//     V1492-GUARD-25.
//
// PowerShell's pipeline forms are read with the line (pipedItemTokens):
// `Get-Item x | Copy-Item -Destination D` copies the producer's items into
// D, and `Get-Item P | Remove-Item`, `Get-ChildItem P | Remove-Item`
// (Move-Item, Rename-Item, Clear-Content, Set-Content and Add-Content too,
// aliases included) act on the producer's paths, which no row read.

// copyIntoTokens returns the paths a copy, move or link writes inside its
// destination, read as a folder (copySpecOf).
func copyIntoTokens(cmd *Command) []pathToken {
	spec, ok := copySpecOf(cmd)
	if !ok {
		return nil
	}
	return spec.tokens()
}

// copyInto is a copy, move or link read for the paths it writes inside its
// destination.
type copyInto struct {
	srcs []string
	dst  string
	// recursive: a source may be a folder copied whole (or moved).
	recursive bool
	// contents: every source's contents are written into dst (cp -T).
	contents bool
	// destParam: dst is a PowerShell -Destination value, which is written
	// whatever the positionals say (the piped form has none).
	destParam bool
	// slashContents: a source with a trailing separator copies its
	// contents (rsync).
	slashContents bool
}

// copyRecursiveFlags are the short letters of a recursive copy, per
// command; moves are always recursive.
var copyRecursiveFlags = map[string]string{"cp": "rRa", "rsync": "ra"}

// copyRecursiveLong are the long options of a recursive copy.
var copyRecursiveLong = []string{"--recursive", "--archive"}

// copySpecOf reads a copy, move or link unit's sources and destination:
// coreutils cp, mv, install and ln and rsync (parseGNUArgs and its -t, -T
// rules), PowerShell's Copy-Item and Move-Item (-Path, -LiteralPath,
// -Destination or the two positionals), and cmd's copy and move. ok is
// false for any other unit and for one with no destination.
func copySpecOf(cmd *Command) (copyInto, bool) {
	switch cmd.Base {
	case "cp", "mv", "install", "ln", "rsync":
		return gnuCopySpec(cmd)
	case "copy-item", "move-item":
		return psCopySpec(cmd)
	case "copy", "move":
		if cmd.Dialect == DialectCmd || cmd.Dialect == DialectPowerShell {
			return cmdCopySpec(cmd)
		}
	}
	return copyInto{}, false
}

// gnuCopySpec reads coreutils' cp, mv, install and ln and rsync.
func gnuCopySpec(cmd *Command) (copyInto, bool) {
	o, pos := parseGNUArgs(cmd)
	if cmd.Base == "install" && o.flags['d'] {
		return copyInto{}, false // install -d creates its operands as folders
	}
	if cmd.Base == "ln" && len(pos) == 1 && o.targetDir == nil {
		// `ln -s TARGET` makes the link in the current directory.
		pos = append(pos, operand{text: "."})
	}
	srcs, dst, _, _, ok := o.destination(pos)
	if !ok {
		return copyInto{}, false
	}
	c := copyInto{dst: dst.text, recursive: cmd.Base == "mv", contents: o.flags['T'], slashContents: cmd.Base == "rsync"}
	for _, l := range copyRecursiveFlags[cmd.Base] {
		c.recursive = c.recursive || o.flags[byte(l)]
	}
	c.recursive = c.recursive || (copyRecursiveFlags[cmd.Base] != "" && cmd.HasLongFlag(copyRecursiveLong...))
	for _, s := range srcs {
		c.srcs = append(c.srcs, s.text)
	}
	return c, true
}

// psCopySpec reads Copy-Item and Move-Item; a unit with no source of its
// own (the piped form) has no srcs.
func psCopySpec(cmd *Command) (copyInto, bool) {
	named, pos := psArgs(cmd, copyItemParams)
	var c copyInto
	for _, p := range []string{"path", "literalpath"} {
		if v, ok := named[p]; ok {
			c.srcs = append(c.srcs, splitPSList(v.text)...)
		}
	}
	if len(c.srcs) == 0 && len(pos) > 0 {
		// PowerShell binds the first positional to -Path whether or not
		// -Destination is named, so `Copy-Item settings.json -Destination
		// "$HOME\.claude"` copies settings.json there (review R7-M1,
		// v1.49.2 lane GUARD follow-up); only with no -Destination is the
		// next positional the destination.
		c.srcs, pos = splitPSList(pos[0].text), pos[1:]
	}
	if v, ok := named["destination"]; ok {
		c.dst, c.destParam = v.text, true
	} else if len(pos) > 0 {
		c.dst = pos[0].text
	} else {
		return copyInto{}, false
	}
	c.recursive = cmd.Base == "move-item" || psHasParam(cmd, "recurse", 1)
	return c, true
}

// splitPSList splits a PowerShell array argument (`a,b`) into its items.
func splitPSList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cmdCopySpec reads cmd's `copy [/opts] SRC[+SRC...] [DEST]` and `move`: the
// last operand is the destination, and each `+` part of a source a file
// it may name the copy after.
func cmdCopySpec(cmd *Command) (copyInto, bool) {
	var ops []string
	for _, a := range cmd.Args() {
		if a != "" && a[0] != '/' {
			ops = append(ops, a)
		}
	}
	if len(ops) < 2 {
		return copyInto{}, false
	}
	c := copyInto{dst: ops[len(ops)-1], recursive: cmd.Base == "move"}
	for _, s := range ops[:len(ops)-1] {
		c.srcs = append(c.srcs, strings.Split(s, "+")...)
	}
	return c, true
}

// tokens returns the write tokens of the paths c writes in its destination.
func (c copyInto) tokens() []pathToken {
	var out []pathToken
	if c.destParam {
		out = append(out, writeTo(c.dst))
	}
	if c.contents {
		return append(out, writeInto(c.dst, c.recursive))
	}
	if r165Record(c.dst) {
		// The destination is one of R-165's records, which its own rows
		// judge as written; a name inside it is a path no row protects, and
		// reading it as observer configuration would report R-160 for it.
		return out
	}
	for _, s := range c.srcs {
		name, kind := copySourceName(s, c.slashContents)
		switch kind {
		case copyNamed:
			p := joinInto(c.dst, name)
			out = append(out, writeTo(p))
			if c.recursive {
				out = append(out, writeInto(p, true))
			}
		case copyContents:
			out = append(out, writeInto(c.dst, c.recursive))
		}
	}
	return out
}

// r165Record reports a path that is one of R-165's records (the consent
// records, the kept AI gateway admin token, the telemetry notice record).
// Every pattern is "**/"-anchored, so no home is needed.
func r165Record(p string) bool {
	for _, pats := range [][]pathPattern{consentRecordPatterns, aigwTokenRecordPatterns, telemetryNoticePatterns} {
		if _, ok := pathPatternMatch(p, "", pats); ok {
			return true
		}
	}
	return false
}

// copySourceKind is how a copy source names what it writes.
type copySourceKind uint8

// copySourceKind values.
const (
	// copyNamed: the source's last name is written in the destination.
	copyNamed copySourceKind = iota
	// copyContents: the source's contents are (`dir/.`, rsync's `dir/`).
	copyContents
	// copyUnread: a glob or an expansion names the source
	// (V1492-GUARD-51, V1492-GUARD-25).
	copyUnread
)

// copySourceName returns the name a copy source writes in its destination
// and how it names it. A trailing separator copies the folder's contents
// for rsync (slashContents); cp copies the folder itself (`cp -r dir/ d`
// makes d/dir), which the named reading, recursive, covers.
func copySourceName(src string, slashContents bool) (string, copySourceKind) {
	t := strings.TrimRight(src, `/\`)
	if t == "" {
		return "", copyUnread
	}
	if slashContents && len(t) < len(src) {
		return "", copyContents
	}
	name := t[strings.LastIndexAny(t, `/\`)+1:]
	switch {
	case name == ".":
		return "", copyContents
	case name == ".." || name == "~" || strings.ContainsAny(name, "{$`%"):
		return "", copyUnread
	}
	// A glob name is joined as written: the write rows read the joined
	// glob for every protected name it can match (V1492-GUARD-51).
	return name, copyNamed
}

// joinInto returns name inside dir, with dir's separator.
func joinInto(dir, name string) string {
	sep := "/"
	if strings.Contains(dir, `\`) && !strings.Contains(dir, "/") {
		sep = `\`
	}
	return strings.TrimRight(dir, `/\`) + sep + name
}

// pipedItemConsumers are the PowerShell cmdlets that act on the items a
// pipeline hands them, by how they act: they remove them (Remove-Item, and
// Move-Item and Rename-Item, which take the name away), write them
// (Clear-Content; Set-Content and Add-Content only with no path of their
// own, else the pipeline is their content), or copy them into their
// destination (Copy-Item).
var pipedItemConsumers = map[string]pipedItemUse{
	"remove-item": pipedRemove, "move-item": pipedRemove, "rename-item": pipedRemove,
	"clear-content": pipedWrite, "set-content": pipedWriteNoPath, "add-content": pipedWriteNoPath,
	"copy-item": pipedCopy,
}

// pipedItemUse is how a consumer acts on its piped items.
type pipedItemUse uint8

// pipedItemUse values.
const (
	pipedRemove pipedItemUse = iota
	pipedWrite
	pipedWriteNoPath
	pipedCopy
)

// psItemProducers are the cmdlets (and aliases) whose output is file
// items: an item each path names, or (children) the items inside it.
var psItemProducers = map[string]bool{
	"get-item": false, "gi": false, "resolve-path": false, "rvpa": false,
	"get-childitem": true, "gci": true, "ls": true, "dir": true,
}

// psScriptBlockStages run a script block once per piped item, with the
// item as `$_` (`$PSItem`).
var psScriptBlockStages = setOf("foreach-object", "foreach", "%")

// psBlockWriters are the words in such a block that write or remove the
// item: a writer cmdlet or alias, or a .NET member of the item that does.
var psBlockWriters = setOf("remove-item", "ri", "rm", "del", "erase", "rd", "rmdir", "move-item", "mi", "mv", "move",
	"rename-item", "rni", "ren", "set-content", "sc", "add-content", "ac", "clear-content", "clc", "out-file",
	"copy-item", "cpi", "cp", "copy", "set-acl", "new-item", "ni")

// psBlockMembers are the item members that write or remove it.
var psBlockMembers = []string{".delete(", ".moveto(", ".copyto(", ".replace(", ".encrypt(", ".create(", ".appendtext(", ".open("}

// scriptBlockWrites reports a ForEach-Object stage whose block writes or
// removes the piped item (V1492-GUARD-61, deny-biased: any writer in the
// block is read as acting on the item).
func scriptBlockWrites(cmd *Command) bool {
	if !psScriptBlockStages[cmd.Base] {
		return false
	}
	for _, w := range cmd.Argv[1:] {
		l := strings.ToLower(w)
		if psBlockWriters[l] {
			return true
		}
		for _, m := range psBlockMembers {
			if strings.Contains(l, m) {
				return true
			}
		}
	}
	return false
}

// psContentParams are Set-Content's and Add-Content's valued parameters
// read here: a path of its own, or the value it writes.
var psContentParams = map[string]int{
	"path": 3, "literalpath": 1, "value": 2, "encoding": 1, "filter": 1, "include": 1,
	"exclude": 1, "stream": 2, "credential": 1,
}

// psProducerParams are the item producers' valued parameters read here.
var psProducerParams = map[string]int{"path": 1, "literalpath": 1, "filter": 1, "include": 1, "exclude": 1, "depth": 1, "attributes": 2}

// pipedItemTokens returns the write tokens of a PowerShell consumer
// (pipedItemConsumers) piped the items of a producer on the same line
// (psItemProducers), through any filters: the producer's paths are the
// consumer's. ok is false, and nothing is returned, for any other unit.
func pipedItemTokens(ctx *MatchContext, cmd *Command) []pathToken {
	use, ok := pipedItemConsumers[cmd.Base]
	if !ok {
		if cmd.Dialect != DialectPowerShell || !scriptBlockWrites(cmd) {
			return nil
		}
		use = pipedRemove
	}
	if use == pipedWriteNoPath {
		named, pos := psArgs(cmd, psContentParams)
		if _, ok := named["path"]; ok || len(pos) > 0 {
			return nil
		}
		if _, ok := named["literalpath"]; ok {
			return nil
		}
	}
	// Every stage between the producer and the consumer is read as passing
	// every item (V1492-GUARD-61, deny-biased: Tee-Object, Write-Output,
	// Get-Unique as well as the filters); a bound on them that ended in no
	// reading made a long pipeline pass, the fail-open the guard's other
	// bounds avoid (review R7-M2). The walk starts only at a consumer and
	// stops at a producer or at another consumer, so each unit is walked
	// past once.
	prev := cmd
	for {
		if sep, ok := pipeStepSep(prev); !ok || sep != sepPipe {
			return nil
		}
		if prev = pipelinePrev(ctx, prev); prev == nil {
			return nil
		}
		if _, ok := psItemProducers[prev.Base]; ok {
			break
		}
		if lit := pipedLiteralPaths(prev); lit != nil {
			return pipedUseTokens(cmd, use, lit, false, false)
		}
		if _, ok := pipedItemConsumers[prev.Base]; ok || scriptBlockWrites(prev) {
			return nil
		}
	}
	children := psItemProducers[prev.Base]
	named, pos := psArgs(prev, psProducerParams)
	var paths []string
	for _, p := range []string{"path", "literalpath"} {
		if v, ok := named[p]; ok {
			paths = append(paths, splitPSList(v.text)...)
		}
	}
	for _, p := range pos {
		paths = append(paths, splitPSList(p.text)...)
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	return pipedUseTokens(cmd, use, paths, children, children && psHasParam(prev, "recurse", 1))
}

// pipedUseTokens are a consumer's write tokens for the paths its producer
// names: children when the items are the paths' children (deep: at any
// depth).
func pipedUseTokens(cmd *Command, use pipedItemUse, paths []string, children, deep bool) []pathToken {
	var out []pathToken
	switch use {
	case pipedCopy:
		c, ok := psCopySpec(cmd)
		if !ok {
			return nil
		}
		if children {
			return []pathToken{writeInto(c.dst, c.recursive)}
		}
		c.srcs, c.destParam = paths, false
		return c.tokens()
	case pipedRemove:
		for _, p := range paths {
			out = append(out, writeTo(p), writeInto(p, true))
		}
	default:
		for _, p := range paths {
			out = append(out, writeTo(p))
			if children {
				out = append(out, writeInto(p, deep))
			}
		}
	}
	return out
}

// pipedLiteralPaths returns the paths a pipeline's first stage names when
// it is a string (`"$HOME\.claude\settings.json" | Remove-Item`) or a
// variable the line assigns (`$f = '...'; $f | Remove-Item`), and nil for
// any other stage (V1492-GUARD-61).
func pipedLiteralPaths(cmd *Command) []string {
	if len(cmd.Argv) != 1 {
		return nil
	}
	w := cmd.Argv[0]
	switch {
	case strings.HasPrefix(w, "$") && !strings.ContainsAny(w[1:], `.([{/\`):
		return lineFillValues(lineVarsFor(cmd), w)
	case strings.ContainsAny(w, `/\`) || strings.HasPrefix(w, "~"):
		// The lexer takes a string's quotes off, so a path-shaped first
		// stage is read as the string it names (deny-biased: a script run
		// by its path is read so too).
		return splitPSList(w)
	}
	return nil
}
