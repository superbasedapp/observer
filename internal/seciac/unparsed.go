package seciac

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// SkipNotParsed is the coverage skip reason of a file the engine could not
// parse: it was not checked, so a run that names one is never clean.
const SkipNotParsed = secscan.SkipNotParsed

// MaxUnparsed caps the unparsed files one run lists; a note counts the rest.
const MaxUnparsed = 200

// unparsedRule reads one engine's log line for a file it could not parse:
// the path it names, ok when the line is such a report. Only the path is
// read, never the engine's error text (it quotes the file).
type unparsedRule struct {
	engine EngineID
	line   func(line string) (path string, ok bool)
}

// unparsedRules is the table of engine log lines, walked top-down.
var unparsedRules = []unparsedRule{
	// Trivy 0.75.0, without --quiet, on stderr (live, 2026-12-15):
	// "<time>\tERROR\t[terraform parser] Error parsing file\tmodule=\"root\"
	// file_path=\"infra/broken.tf\" cause=\"...\" err=\"...\"".
	{Trivy, func(line string) (string, bool) {
		parts := strings.SplitN(line, "\t", 4)
		if len(parts) != 4 {
			return "", false
		}
		level := strings.TrimSpace(parts[1])
		if (level != "ERROR" && level != "WARN") || !strings.Contains(strings.ToLower(parts[2]), "pars") {
			return "", false
		}
		v, _ := logfmtValue(parts[3], "file_path")
		return v, true
	}},
	// KICS v2.2.0 with --ci --log-format json, on stdout (live, 2026-12-15):
	// {"level":"error","error":"...","message":"failed to parse file
	// content: /abs/infra/broken.tf"}.
	{KICS, func(line string) (string, bool) {
		if !strings.HasPrefix(line, "{") {
			return "", false
		}
		var l struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(line), &l) != nil || l.Level != "error" {
			return "", false
		}
		p, ok := strings.CutPrefix(l.Message, kicsParseFailed)
		return strings.TrimSpace(p), ok
	}},
}

// kicsParseFailed starts KICS's log message for a file it could not parse.
const kicsParseFailed = "failed to parse file content: "

// UnparsedFiles returns the project-relative files an engine's log says it
// could not parse, each once, in the order logged, at most MaxUnparsed, and
// how many more it reported: past the cap, or a path that does not
// normalize under root (still a file that was not checked).
func UnparsedFiles(id EngineID, log []byte, root string) (files []string, more int) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(log))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		for _, r := range unparsedRules {
			if r.engine != id {
				continue
			}
			raw, ok := r.line(sc.Text())
			if !ok {
				continue
			}
			rel, why := secscan.NormalizeLocation(raw, root)
			switch {
			case why != secscan.LocOK:
				more++
			case seen[rel]:
			case len(files) >= MaxUnparsed:
				seen[rel] = true
				more++
			default:
				seen[rel] = true
				files = append(files, rel)
			}
			break
		}
	}
	return files, more
}

// logfmtValue returns the value of key in a logfmt field list (key=value
// pairs, a value bare or double-quoted with backslash escapes). The list is
// read pair by pair, so a key named inside another field's quoted value is
// never taken for a field.
func logfmtValue(s, key string) (string, bool) {
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq < 0 {
			return "", false
		}
		k := s[i : i+eq]
		if strings.ContainsAny(k, " \"") {
			return "", false
		}
		i += eq + 1
		var v strings.Builder
		if i < len(s) && s[i] == '"' {
			i++
			closed := false
			for i < len(s) {
				c := s[i]
				if c == '\\' && i+1 < len(s) {
					switch s[i+1] {
					case 'n':
						v.WriteByte('\n')
					case 't':
						v.WriteByte('\t')
					default:
						v.WriteByte(s[i+1])
					}
					i += 2
					continue
				}
				if c == '"' {
					i++
					closed = true
					break
				}
				v.WriteByte(c)
				i++
			}
			if !closed {
				return "", false
			}
		} else {
			for i < len(s) && s[i] != ' ' {
				v.WriteByte(s[i])
				i++
			}
		}
		if k == key {
			return v.String(), true
		}
	}
	return "", false
}
