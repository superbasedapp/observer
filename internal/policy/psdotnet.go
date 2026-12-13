package policy

import (
	"regexp"
	"strings"
)

// PowerShell .NET writes and downloads (v1.49.2 lane GUARD round 5, review
// P7, the lead's ruling: fix now, the same class as P6). Set-Content,
// Out-File, Copy-Item and `>` reach the write rows as ordinary units, but a
// static [IO.File] call or a WebClient download is an expression the
// cmdlet readers never see: `[IO.File]::WriteAllText("$HOME\.claude\
// settings.json", '{}')` and `(New-Object Net.WebClient).DownloadFile(url,
// "$HOME\.claude\settings.json")` passed. Each call's file operands that
// it writes are write tokens (psDotNetWriteTokens), judged as `cp x FILE`.

// psDotNetCall is one row of the .NET calls psDotNetWriteTokens reads: a
// pattern whose first submatch names the method (or the type, for a
// constructor), the argument positions (0-based) each method writes, and
// whether they are directories the call writes names into at any depth
// (an archive's members) rather than files. A row with need set counts
// only when the unit's text also matches need (a FileInfo is a write only
// when a writing method is called on it).
type psDotNetCall struct {
	re       *regexp.Regexp
	operands map[string][]int
	dir      bool
	need     *regexp.Regexp
}

// psDotNetCalls are the .NET calls that write or remove a file (round 5,
// review P7; round 6, review R5-M1(b) and R5-S2, and the removals beside
// P9):
//   - a static [IO.File] call, with or without the System namespace: the
//     file for the single-file writers, Open (deny-biased: its access
//     argument is not read) and Delete; the destination for Copy; both
//     files for Move (the source is removed); the destination and backup
//     for Replace (the source is removed too);
//   - a WebClient download on any object: its file name;
//   - [IO.Directory]::Delete and ::Move: the directories, at any depth;
//   - [IO.Compression.ZipFile]::ExtractToDirectory and
//     [IO.Compression.ZipFileExtensions]::ExtractToDirectory: the
//     destination, at any depth; ExtractToFile, CreateFromDirectory and
//     ZipFile::Open (deny-biased: its mode is not read): the file;
//   - an archive's or an entry's own ExtractToDirectory and ExtractToFile:
//     the destination;
//   - a StreamWriter or FileStream made with ::new or New-Object
//     (deny-biased: a FileStream's mode is not read), a FileInfo made with
//     ::new when the unit calls a writing method on it (Create, CreateText,
//     AppendText, Open, OpenWrite, Delete, MoveTo, CopyTo, Replace), and one
//     made with New-Object whatever is called on it: the file; the
//     destination of MoveTo and CopyTo.
var psDotNetCalls = []psDotNetCall{
	{
		re: regexp.MustCompile(`(?i)\[\s*(?:system\.)?io\.file\s*\]\s*::\s*(writealltext|writealllines|writeallbytes|appendalltext|appendalllines|create|createtext|appendtext|open|openwrite|copy|move|replace|delete)\s*\(`),
		operands: map[string][]int{
			"writealltext": {0}, "writealllines": {0}, "writeallbytes": {0},
			"appendalltext": {0}, "appendalllines": {0},
			"create": {0}, "createtext": {0}, "appendtext": {0}, "open": {0}, "openwrite": {0},
			"copy": {1}, "move": {0, 1}, "replace": {0, 1, 2}, "delete": {0},
		},
	},
	{
		re:       regexp.MustCompile(`(?i)\.\s*(downloadfile|downloadfileasync|downloadfiletaskasync)\s*\(`),
		operands: map[string][]int{"downloadfile": {1}, "downloadfileasync": {1}, "downloadfiletaskasync": {1}},
	},
	{
		re:       regexp.MustCompile(`(?i)\[\s*(?:system\.)?io\.directory\s*\]\s*::\s*(delete|move)\s*\(`),
		operands: map[string][]int{"delete": {0}, "move": {0, 1}}, dir: true,
	},
	{
		re:       regexp.MustCompile(`(?i)\[\s*(?:system\.)?io\.compression\.zipfile(?:extensions)?\s*\]\s*::\s*(extracttodirectory)\s*\(`),
		operands: map[string][]int{"extracttodirectory": {1}}, dir: true,
	},
	{
		re:       regexp.MustCompile(`(?i)\[\s*(?:system\.)?io\.compression\.zipfile(?:extensions)?\s*\]\s*::\s*(extracttofile|createfromdirectory|open)\s*\(`),
		operands: map[string][]int{"extracttofile": {1}, "createfromdirectory": {1}, "open": {0}},
	},
	{
		re:       regexp.MustCompile(`(?i)\.\s*(extracttodirectory)\s*\(`),
		operands: map[string][]int{"extracttodirectory": {0}}, dir: true,
	},
	{
		re:       regexp.MustCompile(`(?i)\.\s*(extracttofile)\s*\(`),
		operands: map[string][]int{"extracttofile": {0}},
	},
	{
		re:       regexp.MustCompile(`(?i)\[\s*(?:system\.)?io\.(streamwriter|filestream)\s*\]\s*::\s*new\s*\(`),
		operands: map[string][]int{"streamwriter": {0}, "filestream": {0}},
	},
	{
		re:       regexp.MustCompile(`(?i)\[\s*(?:system\.)?io\.(fileinfo)\s*\]\s*::\s*new\s*\(`),
		operands: map[string][]int{"fileinfo": {0}}, need: psFileInfoWrite,
	},
	{
		re:       regexp.MustCompile(`(?i)\.\s*(moveto|copyto)\s*\(`),
		operands: map[string][]int{"moveto": {0}, "copyto": {0}}, need: psFileInfoMade,
	},
}

// psFileInfoWrite matches a FileInfo method that writes, moves or removes
// its file.
var psFileInfoWrite = regexp.MustCompile(`(?i)\.\s*(create|createtext|appendtext|open|openwrite|delete|moveto|copyto|replace)\s*\(`)

// psFileInfoMade matches a FileInfo the unit makes (::new or New-Object).
var psFileInfoMade = regexp.MustCompile(`(?i)(?:system\.)?io\.fileinfo\b`)

// psNewObjectWriter matches New-Object of a StreamWriter, FileStream or
// FileInfo (the type named positionally or by -TypeName, before or after
// -ArgumentList); its file is the first constructor argument
// (psNewObjectArgs).
var psNewObjectWriter = regexp.MustCompile(`(?i)new-object\b.*?(?:^|[\s:(])(?:system\.)?io\.(streamwriter|filestream|fileinfo)\b`)

// psArgumentList matches a parameter name starting with -a, and its value
// separator; psNewObjectArgs keeps it when the name is New-Object's
// -ArgumentList (any prefix) or its -Args alias.
var psArgumentList = regexp.MustCompile(`(?i)(?:^|\s)-(a[a-z]*)(?:\s*:\s*|\s+)`)

// psNextParam matches the start of the next named parameter in a
// New-Object argument list written without parentheses.
var psNextParam = regexp.MustCompile(`\s-[A-Za-z]`)

// psDotNetWriteTokens returns the write tokens of the .NET file writes,
// removals, extractions and downloads in a PowerShell unit's words
// (psDotNetCalls, and New-Object of a writer). The lexer has taken the
// quotes off and split the call at spaces, so the words are joined again
// and the arguments read up to the call's closing parenthesis (or the end
// of the unit, where the lexer cut it). An operand is a token when the
// guard can read it: literal text, or a home spelling (homePrefixes:
// $HOME, $env:USERPROFILE, ~) followed by literal text. A variable, an
// expression or another environment variable is not read (ledger
// V1492-GUARD-25).
func psDotNetWriteTokens(cmd *Command) []pathToken {
	if cmd.Dialect != DialectPowerShell || len(cmd.Argv) == 0 {
		return nil
	}
	text := strings.Join(cmd.Argv, " ")
	low := strings.ToLower(text)
	if !strings.Contains(text, "::") && !strings.Contains(low, "downloadfile") && !strings.Contains(low, "new-object") && !strings.Contains(low, "extractto") {
		return nil
	}
	var out []pathToken
	add := func(arg string, dir bool) {
		p, ok := psReadableFile(arg)
		switch {
		case !ok:
		case dir:
			out = append(out, writeInto(p, true))
		default:
			out = append(out, writeTo(p))
		}
	}
	for _, c := range psDotNetCalls {
		if c.need != nil && !c.need.MatchString(text) {
			continue
		}
		for _, m := range c.re.FindAllStringSubmatchIndex(text, -1) {
			key := strings.ToLower(text[m[2]:m[3]])
			args := psCallArgs(text[m[1]:])
			for _, i := range c.operands[key] {
				if i < len(args) {
					add(args[i], c.dir)
				}
			}
		}
	}
	if m := psNewObjectWriter.FindStringSubmatchIndex(text); m != nil {
		// A New-Object FileInfo counts whatever is called on it: the call
		// usually follows the parentheses the lexer cut the unit at
		// (`(New-Object IO.FileInfo p).Delete()`), so it is not read
		// (deny-biased).
		if args := psNewObjectArgs(text, m[1]); len(args) > 0 {
			add(args[0], false)
		}
	}
	return out
}

// psNewObjectArgs returns New-Object's constructor arguments: the value of
// -ArgumentList when the unit gives it, else what follows the type name,
// either in parentheses or as a comma-separated list.
func psNewObjectArgs(text string, afterType int) []string {
	rest := text[afterType:]
	for _, m := range psArgumentList.FindAllStringSubmatchIndex(text, -1) {
		name := strings.ToLower(text[m[2]:m[3]])
		if name == "args" || psParamMatches("-"+name, "argumentlist", 1) {
			rest = text[m[1]:]
			break
		}
	}
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "(") {
		return psCallArgs(rest[1:])
	}
	if rest == "" || strings.HasPrefix(rest, "-") {
		return nil
	}
	if loc := psNextParam.FindStringIndex(rest); loc != nil {
		rest = rest[:loc[0]]
	}
	return psCallArgs(rest)
}

// psCallArgs splits a call's argument text (what follows its opening
// parenthesis) at the commas outside quotes and nested parentheses, up to
// the closing parenthesis or the end of the text.
func psCallArgs(s string) []string {
	var args []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				return append(args, strings.TrimSpace(s[start:i]))
			}
			depth--
		case c == ',' && depth == 0:
			args = append(args, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(args, strings.TrimSpace(s[start:]))
}

// psReadableFile returns the file an argument names when the guard can
// read it (psDotNetWriteTokens): its quotes trimmed, a leading home
// spelling kept for the path readers, and no other expansion or
// expression.
func psReadableFile(arg string) (string, bool) {
	p := strings.TrimSpace(arg)
	if len(p) >= 2 && (p[0] == '\'' || p[0] == '"') && p[len(p)-1] == p[0] {
		p = p[1 : len(p)-1]
	}
	p = strings.Trim(p, `'"`)
	if p == "" {
		return "", false
	}
	rest := p
	if r, ok := splitHomePrefix(p); ok {
		rest = r
	}
	if strings.ContainsAny(rest, "$()[]{}`") {
		return "", false
	}
	return p, true
}
