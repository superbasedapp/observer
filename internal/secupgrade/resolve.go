package secupgrade

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
)

// resolve.go answers "what to upgrade" for a package pulled in by others
// (lane S6): for each direct package that brings it in, the smallest
// version of that direct package whose own dependency ranges reach a
// version the advisories do not name. The registry data comes from a
// lookup box (npm view, go list -m): this file only builds the commands
// and reads their output.

// Answer kinds.
const (
	// AnswerUpgrade: a newer version of the direct package brings in a
	// fixed version.
	AnswerUpgrade = "upgrade"
	// AnswerRefresh: the ranges already allow a fixed version; refreshing
	// the package is enough (npm).
	AnswerRefresh = "refresh"
	// AnswerNone: no release of the direct package brings in a fixed
	// version yet.
	AnswerNone = "none"
	// AnswerUnknown: the registry data does not answer it.
	AnswerUnknown = "unknown"
)

// Answer is what to do about one direct package that brings the finding's
// package in.
type Answer struct {
	Direct Pkg    `json:"direct"`
	Kind   string `json:"kind"`
	// To is the direct package's version to upgrade to (AnswerUpgrade).
	To string `json:"to,omitempty"`
	// Brings is the version of the finding's package it then brings in.
	Brings string `json:"brings,omitempty"`
	// NeedUpdate (npm) says the new ranges still allow the old version, so
	// npm keeps it unless the package is refreshed too.
	NeedUpdate bool `json:"need_update,omitempty"`
	// Words is one plain sentence.
	Words string `json:"words"`
}

// Lookup is one lookup's result, stored for the plan.
type Lookup struct {
	Chains  Chains   `json:"chains"`
	Answers []Answer `json:"answers"`
	// Note says why the lookup could not answer at all ("" when it ran).
	Note string `json:"note,omitempty"`
}

// MaxCandidates caps the newer releases of one direct package read.
const MaxCandidates = 40

// unknownAnswer is "could not tell", with the reason.
func unknownAnswer(d Pkg, reason string) Answer {
	return Answer{Direct: d, Kind: AnswerUnknown, Words: "Could not tell: " + reason + "."}
}

// noneAnswer is the plain "no release brings it in" answer.
func noneAnswer(d Pkg, pkg string) Answer {
	return Answer{Direct: d, Kind: AnswerNone, Words: "No release of " + d.Name + " brings in a fixed version of " + pkg + " yet."}
}

// upgradeWords is an upgrade answer's sentence.
func upgradeWords(d Pkg, to, pkg, brings string) string {
	if brings == "" {
		return fmt.Sprintf("Upgrade %s from %s to %s: it no longer brings in %s.", d.Name, d.Version, to, pkg)
	}
	return fmt.Sprintf("Upgrade %s from %s to %s: it brings in %s %s, which the advisories do not name.", d.Name, d.Version, to, pkg, brings)
}

// npmNameRe is a name npm view may be asked about.
var npmNameRe = regexp.MustCompile(`^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$`)

// goPathRe is a module path go list may be asked about.
var goPathRe = regexp.MustCompile(`^[A-Za-z0-9._~/-]+$`)

// lookupMarker starts one package's output in a lookup script.
const lookupMarker = "@@sbo-lookup "

// NPMLookupScript is the box command that reads the registry for a finding
// pulled in by others: each package of the chains (the finding's package
// left out) with every release's dependencies, then the finding's
// package's releases. Names public refuses are left out (a private name is
// never sent). skipped are the names left out.
func NPMLookupScript(f Finding, ch Chains, public func(name string) bool) (script string, skipped []string) {
	seen := map[string]bool{}
	var names []string
	for _, c := range ch.Chains {
		for _, p := range c[:len(c)-1] {
			if !seen[p.Name] {
				seen[p.Name] = true
				names = append(names, p.Name)
			}
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		if !npmNameRe.MatchString(n) || public == nil || !public(n) {
			skipped = append(skipped, n)
			continue
		}
		// name keeps every release an object: npm view prints bare values
		// when the first release lacks a field.
		fmt.Fprintf(&b, "printf '\\n%sdeps %%s\\n' %s; npm view %s name version dependencies --json 2>/dev/null; ", lookupMarker, Quote(n), Quote(n+"@>=0.0.0"))
	}
	if npmNameRe.MatchString(f.Name) && public != nil && public(f.Name) {
		fmt.Fprintf(&b, "printf '\\n%sversions %%s\\n' %s; npm view %s versions --json 2>/dev/null; ", lookupMarker, Quote(f.Name), Quote(f.Name))
	} else {
		skipped = append(skipped, f.Name)
	}
	b.WriteString("true")
	return b.String(), skipped
}

// NPMInfo is what the registry said about one package: its releases and,
// when read, each release's dependencies.
type NPMInfo struct {
	Versions []string
	Deps     map[string]map[string]string
}

// lookupSections splits a lookup script's output into (kind, name) ->
// body.
func lookupSections(out []byte) map[[2]string][]byte {
	sections := map[[2]string][]byte{}
	var key [2]string
	var body bytes.Buffer
	flush := func() {
		if key[1] != "" {
			sections[key] = append([]byte(nil), bytes.TrimSpace(body.Bytes())...)
		}
		body.Reset()
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		if rest, ok := bytes.CutPrefix(line, []byte(lookupMarker)); ok {
			flush()
			kind, name, _ := strings.Cut(strings.TrimSpace(string(rest)), " ")
			key = [2]string{kind, name}
			continue
		}
		body.Write(line)
		body.WriteByte('\n')
	}
	flush()
	return sections
}

// ParseNPMLookup reads an NPMLookupScript's output: one release is a bare
// value, several an array. A release whose dependencies were not printed
// has no Deps entry (unknown), never an empty one.
func ParseNPMLookup(out []byte) map[string]NPMInfo {
	info := map[string]NPMInfo{}
	for key, body := range lookupSections(out) {
		kind, name := key[0], key[1]
		if len(body) == 0 {
			continue
		}
		var items []json.RawMessage
		if body[0] == '[' {
			if json.Unmarshal(body, &items) != nil {
				continue
			}
		} else {
			items = []json.RawMessage{body}
		}
		in := info[name]
		for _, it := range items {
			var s string
			if json.Unmarshal(it, &s) == nil {
				if kind == "versions" {
					in.Versions = append(in.Versions, s)
				}
				continue
			}
			if kind != "deps" {
				continue
			}
			var o struct {
				Version      string            `json:"version"`
				Dependencies map[string]string `json:"dependencies"`
				Error        json.RawMessage   `json:"error"`
			}
			if json.Unmarshal(it, &o) != nil || o.Version == "" {
				continue
			}
			in.Versions = append(in.Versions, o.Version)
			if in.Deps == nil {
				in.Deps = map[string]map[string]string{}
			}
			if o.Dependencies == nil {
				o.Dependencies = map[string]string{}
			}
			in.Deps[o.Version] = o.Dependencies
		}
		info[name] = in
	}
	return info
}

// npmEval is one evaluation of a direct package's version.
type npmEval struct {
	kind       string // "reach", "no", "unknown"
	brings     string
	needUpdate bool
	reason     string
}

// evalNPM walks every chain from the direct package at version d, the way
// npm installs: a package between keeps its locked version while the new
// range allows it, else takes the highest the range allows; the finding's
// package takes the highest its parent's range allows (with a refresh). A
// chain a newer release no longer follows stops bringing the package in;
// at the version now (current) the lock file says it does, so the registry
// data disagreeing is "could not tell".
func evalNPM(f Finding, chs []Chain, d string, current bool, info map[string]NPMInfo) npmEval {
	res := npmEval{kind: "reach"}
	mVersions := info[f.Name].Versions
	var lowest npmVersion
	for _, c := range chs {
		cur := d
		for i := 1; i < len(c); i++ {
			deps, ok := info[c[i-1].Name].Deps[cur]
			if !ok {
				return npmEval{kind: "unknown", reason: "the registry did not list " + c[i-1].Name + " " + cur}
			}
			r, ok := deps[c[i].Name]
			if !ok {
				if current {
					return npmEval{kind: "unknown", reason: "the registry does not show " + c[i-1].Name + " " + cur + " needing " + c[i].Name + ", though the lock file does"}
				}
				// The chain no longer brings the package in.
				break
			}
			rr, ok := parseNPMRange(r)
			if !ok {
				return npmEval{kind: "unknown", reason: fmt.Sprintf("%s %s asks for %s as %q, which is not a version range", c[i-1].Name, cur, c[i].Name, r)}
			}
			if i == len(c)-1 {
				m := rr.maxSatisfying(mVersions)
				if m == "" {
					return npmEval{kind: "unknown", reason: "no release of " + f.Name + " fits " + r}
				}
				aff, known := Affected(f.Ecosystem, m, f.Suggested, f.Affected)
				if !known {
					return npmEval{kind: "unknown", reason: "the version " + m + " does not compare with the advisories"}
				}
				if aff {
					res.kind, res.brings = "no", m
					return res
				}
				if old, ok := parseNPMVersion(f.Version); ok && rr.satisfies(old) {
					res.needUpdate = true
				}
				mv, _ := parseNPMVersion(m)
				if res.brings == "" || compareNPM(mv, lowest) < 0 {
					res.brings, lowest = m, mv
				}
				break
			}
			if lv, ok := parseNPMVersion(c[i].Version); ok && rr.satisfies(lv) {
				cur = c[i].Version
				continue
			}
			cur = rr.maxSatisfying(info[c[i].Name].Versions)
			if cur == "" {
				return npmEval{kind: "unknown", reason: "no release of " + c[i].Name + " fits " + r}
			}
		}
	}
	return res
}

// NPMAnswers answers each direct package of the chains from the registry
// data a lookup read. public is the same check the script used.
func NPMAnswers(f Finding, ch Chains, info map[string]NPMInfo, public func(string) bool) []Answer {
	var out []Answer
	for _, d := range ch.Direct() {
		out = append(out, npmAnswer(f, d, ch.From(d.Name), info, public))
	}
	return out
}

func npmAnswer(f Finding, d Pkg, chs []Chain, info map[string]NPMInfo, public func(string) bool) Answer {
	for _, c := range chs {
		for _, p := range c {
			if public == nil || !public(p.Name) {
				return unknownAnswer(d, p.Name+" is a private package name, so it was not looked up")
			}
		}
	}
	if _, ok := info[f.Name]; !ok {
		return unknownAnswer(d, "the registry did not answer for "+f.Name)
	}
	if _, ok := info[d.Name]; !ok {
		return unknownAnswer(d, "the registry did not answer for "+d.Name)
	}
	now := evalNPM(f, chs, d.Version, true, info)
	if now.kind == "reach" && now.brings != "" {
		return Answer{
			Direct: d, Kind: AnswerRefresh, Brings: now.brings, NeedUpdate: true,
			Words: fmt.Sprintf("No new %s is needed: its ranges already allow %s %s. Refresh %s (npm update %s).", d.Name, f.Name, now.brings, f.Name, f.Name),
		}
	}
	from, ok := parseNPMVersion(d.Version)
	if !ok {
		return unknownAnswer(d, d.Name+"'s version "+d.Version+" does not read")
	}
	type cand struct {
		s string
		v npmVersion
	}
	var cands []cand
	for _, s := range info[d.Name].Versions {
		v, ok := parseNPMVersion(s)
		if ok && len(v.pre) == 0 && compareNPM(v, from) > 0 {
			cands = append(cands, cand{s, v})
		}
	}
	sort.Slice(cands, func(i, j int) bool { return compareNPM(cands[i].v, cands[j].v) < 0 })
	// When the version now does not read, "no release brings a fix" would
	// be a guess: it stays "could not tell" unless a newer release answers.
	unknown := ""
	if now.kind == "unknown" {
		unknown = now.reason
	}
	for _, c := range cands {
		e := evalNPM(f, chs, c.s, false, info)
		switch e.kind {
		case "reach":
			return Answer{Direct: d, Kind: AnswerUpgrade, To: c.s, Brings: e.brings, NeedUpdate: e.needUpdate, Words: upgradeWords(d, c.s, f.Name, e.brings)}
		case "unknown":
			if unknown == "" {
				unknown = e.reason
			}
		}
	}
	if unknown != "" {
		return unknownAnswer(d, unknown)
	}
	return noneAnswer(d, f.Name)
}

// GoGraphScript prints the module graph of the go.mod and go.sum the
// caller placed in the box's folder.
const GoGraphScript = "go mod graph"

// GoVersionsScript reads the releases of the direct modules.
func GoVersionsScript(paths []string) string {
	var b strings.Builder
	b.WriteString("go list -m -versions -json")
	for _, p := range paths {
		b.WriteString(" " + Quote(p))
	}
	return b.String()
}

// GoModsScript reads the go.mod of each module version (go list -m reads
// only the .info and .mod files of a version).
func GoModsScript(mods []Pkg) string {
	var b strings.Builder
	b.WriteString("go list -m -json")
	for _, m := range mods {
		b.WriteString(" " + Quote(m.Name+"@"+m.Version))
	}
	return b.String()
}

// GoModule is one object of `go list -m -json` output.
type GoModule struct {
	Path     string   `json:"Path"`
	Version  string   `json:"Version"`
	Versions []string `json:"Versions"`
	GoMod    string   `json:"GoMod"`
	Error    *struct {
		Err string `json:"Err"`
	} `json:"Error"`
}

// ParseGoList reads a stream of `go list -m -json` objects.
func ParseGoList(out []byte) []GoModule {
	dec := json.NewDecoder(bytes.NewReader(out))
	var mods []GoModule
	for {
		var m GoModule
		if dec.Decode(&m) != nil {
			return mods
		}
		mods = append(mods, m)
	}
}

// GoCandidates are the releases of a direct module newer than its version
// now, oldest first, at most MaxCandidates; more says some were left out.
func GoCandidates(d Pkg, versions []string) (cands []string, more bool) {
	for _, v := range versions {
		if semver.IsValid(v) && semver.Prerelease(v) == "" && semver.Compare(v, d.Version) > 0 {
			cands = append(cands, v)
		}
	}
	semver.Sort(cands)
	if len(cands) > MaxCandidates {
		return cands[:MaxCandidates], true
	}
	return cands, false
}

// GoAnswer answers one direct module from the go.mod of each candidate
// release (mods: version -> go.mod bytes, absent when not read). Go takes
// the highest version any module requires, so one direct module whose new
// release requires a fixed version is enough.
func GoAnswer(f Finding, d Pkg, cands []string, more bool, mods map[string][]byte) Answer {
	if len(cands) == 0 {
		return noneAnswer(d, f.Name)
	}
	unknown, dropped := "", false
	for _, v := range cands {
		b, ok := mods[v]
		if !ok {
			if unknown == "" {
				unknown = "the go.mod of " + d.Name + " " + v + " was not read"
			}
			continue
		}
		req, ok := GoRequires(b)
		if !ok {
			if unknown == "" {
				unknown = "the go.mod of " + d.Name + " " + v + " does not read"
			}
			continue
		}
		m, ok := req[f.Name]
		if !ok {
			dropped = true
			continue
		}
		aff, known := Affected("Go", m, f.Suggested, f.Affected)
		if !known {
			if unknown == "" {
				unknown = "the version " + m + " does not compare with the advisories"
			}
			continue
		}
		if !aff {
			return Answer{Direct: d, Kind: AnswerUpgrade, To: v, Brings: m, Words: upgradeWords(d, v, f.Name, m)}
		}
	}
	switch {
	case unknown != "":
		return unknownAnswer(d, unknown)
	case dropped:
		return unknownAnswer(d, "newer releases of "+d.Name+" no longer list "+f.Name+" in their go.mod")
	case more:
		return unknownAnswer(d, fmt.Sprintf("the first %d newer releases of %s do not bring in a fixed version, and later ones were not read", MaxCandidates, d.Name))
	}
	return noneAnswer(d, f.Name)
}

// ValidGoPath reports a module path a lookup may name.
func ValidGoPath(p string) bool { return goPathRe.MatchString(p) && !strings.HasPrefix(p, "-") }
