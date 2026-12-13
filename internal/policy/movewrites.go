package policy

import (
	"regexp"
	"strings"
)

// Moves, renames, Windows copies and Start-Process redirects as writes
// (review P9, v1.49.2 lane GUARD round 6). Each is a row of the writer
// tables the write rows already read (moveBases, writeBases, destBases in
// rules_boundary.go, and the tokens here, appended by valuedWriteTokens):
//
//   - a move or rename modifies every operand (moveBases): the source is
//     removed, the destination written. A source is also read as a folder
//     (writeInto, deep), so moving a protected file's folder away
//     (`mv ~/.claude ~/.claude.off`) is judged by what it holds, the way
//     `rm -r` of it is. The destination is not read as a folder: moving a
//     file into the home directory writes one name there, not every path
//     under it. A rename's new name is joined to its source's folder
//     (`ren %USERPROFILE%\.claude\x.json settings.json`);
//   - robocopy writes into its destination folder at any depth (with
//     /MIR or /PURGE it also deletes there), with /MOV or /MOVE it removes
//     its sources, and /LOG:FILE (and /LOG+:, /UNILOG:, /UNILOG+:) writes
//     the log; xcopy writes its destination, a file or a folder;
//   - Start-Process -RedirectStandardOutput and -RedirectStandardError
//     (and their aliases -RSO, -RSE) write their files.

// moveBases are the move and rename verbs: PowerShell's Move-Item and
// Rename-Item (and their aliases), POSIX mv and rename(1), and cmd's
// move, ren and rename builtins.
var moveBases = setOf("mv", "move-item", "move", "rename-item", "ren", "rename")

// renameBases are the verbs whose second operand is a new name in the
// source's folder, not a path.
var renameBases = setOf("rename-item", "ren", "rename")

// moveWriteTokens returns the write tokens of a move, a rename, a Windows
// copy or a Start-Process redirect, empty for any other unit.
func moveWriteTokens(cmd *Command) []pathToken {
	switch {
	case moveBases[cmd.Base]:
		return moveSourceTokens(cmd)
	case cmd.Base == "robocopy":
		return robocopyTokens(cmd)
	case cmd.Base == "xcopy":
		return xcopyTokens(cmd)
	case cmd.Base == "start-process":
		return startProcessRedirectTokens(cmd)
	}
	return nil
}

// moveSourceTokens reads a move's sources as folders it removes (deep),
// and a rename's new name joined to its source's folder.
func moveSourceTokens(cmd *Command) []pathToken {
	pos := cmd.Positionals()
	if len(pos) == 0 {
		return nil
	}
	var out []pathToken
	if renameBases[cmd.Base] && (cmd.Base != "rename" || cmd.Dialect == DialectCmd) {
		src := pos[0]
		out = append(out, writeInto(src, true))
		names := psParamValues(cmd, "newname", 1)
		if len(pos) > 1 {
			names = append(names, pos[1])
		}
		for _, n := range names {
			if n != "" && !strings.ContainsAny(n, `/\`) {
				out = append(out, writeTo(siblingPath(src, n)))
			}
		}
		return out
	}
	sources := pos
	switch {
	case cmd.Dialect == DialectPowerShell && len(psParamValues(cmd, "destination", 3)) > 0:
		dests := setOf(psParamValues(cmd, "destination", 3)...)
		sources = nil
		for _, p := range pos {
			if !dests[p] {
				sources = append(sources, p)
			}
		}
	case cmd.Base == "rename":
		// rename(1) (util-linux or perl): the expression words are read as
		// sources too (deny-biased).
	default:
		if dir, ok := targetDir(cmd); ok {
			// `mv -t DIR SRC...`: DIR is the destination
			// (valuedWriteTokens), never a source.
			sources = nil
			for _, p := range pos {
				if p != dir {
					sources = append(sources, p)
				}
			}
		} else if len(pos) >= 2 {
			sources = pos[:len(pos)-1]
		}
	}
	for _, s := range sources {
		out = append(out, writeInto(s, true))
	}
	return out
}

// siblingPath returns name in the folder of p, with p's separator.
func siblingPath(p, name string) string {
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		return name
	}
	return p[:i+1] + name
}

// winOption matches a Windows copy tool's option word (`/MIR`, `/E`,
// `/LOG:file`, `/R:3`); its value, if any, is the second group.
var winOption = regexp.MustCompile(`^/([A-Za-z]+\+?)(?::(.*))?$`)

// winCopyArgs splits a robocopy or xcopy argv into its operands and its
// options (lowercased name, value), under any dialect: a word that is an
// option to the tool is one wherever the line came from.
func winCopyArgs(cmd *Command) (operands []string, opts map[string][]string) {
	opts = map[string][]string{}
	for _, a := range cmd.Args() {
		if m := winOption.FindStringSubmatch(a); m != nil {
			name := strings.ToLower(m[1])
			opts[name] = append(opts[name], m[2])
			continue
		}
		if a != "" {
			operands = append(operands, a)
		}
	}
	return operands, opts
}

// robocopyTokens reads robocopy SOURCE DEST [FILE...] [options].
func robocopyTokens(cmd *Command) []pathToken {
	ops, opts := winCopyArgs(cmd)
	var out []pathToken
	if len(ops) >= 2 {
		out = append(out, writeInto(ops[1], true))
	}
	if len(ops) >= 1 && (opts["mov"] != nil || opts["move"] != nil) {
		out = append(out, writeInto(ops[0], true))
	}
	for _, name := range []string{"log", "log+", "unilog", "unilog+"} {
		for _, v := range opts[name] {
			if v != "" {
				out = append(out, writeTo(v))
			}
		}
	}
	return out
}

// xcopyTokens reads xcopy SOURCE [DEST] [options]: the destination is a
// file or a folder (xcopy asks which), read as both.
func xcopyTokens(cmd *Command) []pathToken {
	ops, _ := winCopyArgs(cmd)
	if len(ops) < 2 {
		return nil
	}
	dest := ops[len(ops)-1]
	return []pathToken{writeTo(dest), writeInto(dest, true)}
}

// startProcessRedirectTokens reads Start-Process's output redirects.
func startProcessRedirectTokens(cmd *Command) []pathToken {
	var out []pathToken
	for _, p := range []struct {
		name string
		min  int
	}{{"redirectstandardoutput", 17}, {"redirectstandarderror", 17}, {"rso", 3}, {"rse", 3}} {
		for _, v := range psParamValues(cmd, p.name, p.min) {
			if v != "" {
				out = append(out, writeTo(v))
			}
		}
	}
	return out
}
