package secassessapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxSpecBytes is the most bytes of an OpenAPI file that is read. A larger file
// is refused with its own reason: the test reads one file and nothing it names.
const MaxSpecBytes = 4 << 20

// MaxOperations is the most operations one test lists. A file with more says so
// and the rest are not tested; they are never counted as clean.
const MaxOperations = 500

// The refusal codes of the file and the base address. Each has a plain sentence
// (Refusal.Words) the dialog shows as it is.
const (
	CodeNotLoopback = "base_not_loopback"
	CodeBaseNoPort  = "base_no_port"
	CodeBaseBad     = "base_bad"
	// CodeBaseObserver: the base address names a port Observer itself listens on.
	CodeBaseObserver = "base_is_observer"
	CodeSwagger2     = "swagger_2"
	CodeVersion      = "version_not_read"
	CodeExternalRef  = "external_ref"
	CodeNotOpenAPI   = "not_openapi"
	CodeFileTooLarge = "file_too_large"
	CodeNoOperations = "no_operations"
)

// Refusal is a plain reason a file or an address was not accepted.
type Refusal struct {
	// Code is the closed word of the reason.
	Code string `json:"code"`
	// Words is the sentence the dialog shows.
	Words string `json:"words"`
}

// Error returns the sentence, so a Refusal can travel as an error.
func (r Refusal) Error() string { return r.Words }

// Param is a path or query parameter of an operation with the value the test
// sends for it.
type Param struct {
	Name string `json:"name"`
	// Value is the value the test sends: the file's example, default or first
	// listed value, else a guess for a path parameter. Have is false when there is
	// none (a required query parameter with no value to send).
	Value string `json:"value"`
	Have  bool   `json:"have"`
	// Guessed says Value is not from the file: a path parameter the file gives no
	// example for is sent as "1".
	Guessed bool `json:"guessed,omitempty"`
}

// Op is one operation of the file, reduced to what the three checks read.
type Op struct {
	// ID is "METHOD /path/{template}", the operation's name in every record.
	ID     string `json:"id"`
	Method string `json:"method"`
	Path   string `json:"path"`
	// Summary is the file's own one-line description, cleaned and clipped.
	Summary string   `json:"summary,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	// Secured says the file declares a login for the operation: its own
	// security list, else the file-wide one, and an empty list or an empty
	// requirement means no login is declared.
	Secured bool `json:"secured"`
	// Scopes are the scope or role names the declared security names; an operation
	// with some is held to CWE-863, one with none to CWE-862.
	Scopes []string `json:"scopes,omitempty"`
	// Admin says the operation is an admin call: a path segment, a tag or a scope
	// named admin.
	Admin bool `json:"admin"`
	// PathParams and Query are the parameters in the file's order; Query holds
	// the required ones only.
	PathParams []Param `json:"path_params,omitempty"`
	Query      []Param `json:"query,omitempty"`
	// Body is the JSON body sent with a data-changing call: the file's example, else
	// "{}". BodyUnsupported names a body type the test does not send.
	Body            string `json:"-"`
	HasBody         bool   `json:"has_body,omitempty"`
	BodyUnsupported bool   `json:"body_unsupported,omitempty"`
	// Line is the line of the file that holds the path, for the finding's location.
	Line int `json:"line"`
}

// Safe reports whether the operation only reads: GET, HEAD or OPTIONS.
func (o Op) Safe() bool { return SafeMethod(o.Method) }

// SafeMethod reports whether the method only reads.
func SafeMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// Spec is the part of an OpenAPI file the test reads.
type Spec struct {
	// Version is the file's own openapi version text ("3.0.3", "3.1.0").
	Version string `json:"version"`
	Title   string `json:"title,omitempty"`
	Ops     []Op   `json:"ops"`
	// Over is how many operations past MaxOperations were left out.
	Over int `json:"over,omitempty"`
}

// ReadSpec reads one OpenAPI 3.0 or 3.1 file given as bytes (JSON or YAML). It
// reads nothing else: a reference to another file or address is refused, a
// Swagger 2.0 file is refused with its own reason, and the version word is
// checked before the file is loaded, so a refusal never depends on a library's
// error text.
func ReadSpec(data []byte) (Spec, *Refusal) {
	if len(data) > MaxSpecBytes {
		return Spec{}, &Refusal{CodeFileTooLarge, fmt.Sprintf("The file is over %d MiB, so it was not read. Use a smaller OpenAPI file.", MaxSpecBytes>>20)}
	}
	tree, err := parseTree(data)
	if err != nil {
		return Spec{}, &Refusal{CodeNotOpenAPI, "The file is not valid JSON or YAML, so it was not read as an OpenAPI description."}
	}
	root, ok := tree.(map[string]any)
	if !ok {
		return Spec{}, &Refusal{CodeNotOpenAPI, "The file is not an OpenAPI description: it has no top-level object."}
	}
	if sw, has := root["swagger"]; has {
		return Spec{}, &Refusal{CodeSwagger2, "This is a Swagger " + clip(fmt.Sprint(sw), 8) + " file. The test reads OpenAPI 3.0 and 3.1 files only; convert it to OpenAPI 3 first."}
	}
	ver, _ := root["openapi"].(string)
	if !strings.HasPrefix(ver, "3.0") && !strings.HasPrefix(ver, "3.1") {
		return Spec{}, &Refusal{CodeVersion, "The file does not say it is OpenAPI 3.0 or 3.1 (its openapi line is missing or names another version), so it was not read."}
	}
	if hasExternalRef(tree) {
		return Spec{}, &Refusal{CodeExternalRef, "The file refers to another file or address with a $ref outside itself. The test reads this one file only and follows nothing, so put the pieces into the one file or remove the reference."}
	}
	rd := &reader{root: root}
	spec := Spec{Version: ver}
	if info := asMap(root["info"]); info != nil {
		spec.Title = clip(oneLine(asString(info["title"])), 80)
	}
	lines := strings.Split(string(data), "\n")
	paths := asMap(rd.deref(root["paths"]))
	names := make([]string, 0, len(paths))
	for p := range paths {
		if strings.HasPrefix(p, "/") {
			names = append(names, p)
		}
	}
	sort.Strings(names)
	for _, p := range names {
		item := asMap(rd.deref(paths[p]))
		if item == nil {
			continue
		}
		var order []string
		for m := range item {
			if pathMethods[strings.ToLower(m)] {
				order = append(order, strings.ToLower(m))
			}
		}
		sort.Slice(order, func(i, j int) bool {
			if ri, rj := methodRank(order[i]), methodRank(order[j]); ri != rj {
				return ri < rj
			}
			return order[i] < order[j]
		})
		for _, m := range order {
			op := asMap(rd.deref(item[m]))
			if op == nil {
				continue
			}
			if len(spec.Ops) >= MaxOperations {
				spec.Over++
				continue
			}
			spec.Ops = append(spec.Ops, rd.readOp(item, op, strings.ToUpper(m), p, lines))
		}
	}
	if len(spec.Ops) == 0 {
		return spec, &Refusal{CodeNoOperations, "The file lists no operations, so there is nothing to test."}
	}
	return spec, nil
}

// pathMethods are the keys of a path item that hold an operation.
var pathMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true,
}

// reader walks the decoded tree of one file. Its only reference rule is a
// pointer inside the same file; hasExternalRef has already refused every other.
type reader struct {
	root map[string]any
}

// maxRefDepth bounds a chain of references (a loop ends it).
const maxRefDepth = 16

// deref follows a chain of local references to the value it names, nil when a
// pointer names nothing or the chain loops.
func (r *reader) deref(v any) any {
	for i := 0; i < maxRefDepth; i++ {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		ref, ok := m["$ref"].(string)
		if !ok {
			return v
		}
		v = r.pointer(ref)
		if v == nil {
			return nil
		}
	}
	return nil
}

// pointer resolves "#/a/b" against the file's root.
func (r *reader) pointer(ref string) any {
	ref = strings.TrimSpace(ref)
	if ref == "#" {
		return r.root
	}
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	var cur any = r.root
	for _, part := range strings.Split(ref[2:], "/") {
		if u, err := url.PathUnescape(part); err == nil {
			part = u
		}
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		switch t := cur.(type) {
		case map[string]any:
			cur = t[part]
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			cur = t[i]
		default:
			return nil
		}
		if cur == nil {
			return nil
		}
	}
	return cur
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// sortedKeys lists a map's keys in order, so a choice among examples never
// depends on the map's iteration order.
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// methodRank orders the methods of one path: reads first.
func methodRank(m string) int {
	switch strings.ToUpper(m) {
	case "GET":
		return 0
	case "HEAD":
		return 1
	case "OPTIONS":
		return 2
	case "POST":
		return 3
	case "PUT":
		return 4
	case "PATCH":
		return 5
	case "DELETE":
		return 6
	}
	return 9
}

// parseTree decodes the file as JSON or YAML into a plain tree.
func parseTree(data []byte) (any, error) {
	trim := bytes.TrimSpace(data)
	var out any
	if len(trim) > 0 && trim[0] == '{' {
		if err := json.Unmarshal(trim, &out); err != nil {
			return nil, fmt.Errorf("secassessapi.parseTree: %w", err)
		}
		return out, nil
	}
	if err := yaml.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("secassessapi.parseTree: %w", err)
	}
	return normalize(out), nil
}

// normalize turns the YAML decoder's map[any]any into map[string]any.
func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			t[k] = normalize(x)
		}
		return t
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[fmt.Sprint(k)] = normalize(x)
		}
		return m
	case []any:
		for i := range t {
			t[i] = normalize(t[i])
		}
		return t
	}
	return v
}

// hasExternalRef reports whether any $ref of the tree points outside the file
// (anything that does not start with "#").
func hasExternalRef(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if k == "$ref" {
				if s, ok := x.(string); ok && !strings.HasPrefix(strings.TrimSpace(s), "#") {
					return true
				}
			}
			if hasExternalRef(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if hasExternalRef(x) {
				return true
			}
		}
	}
	return false
}

// readOp reduces one operation.
func (r *reader) readOp(item, op map[string]any, method, path string, lines []string) Op {
	o := Op{
		ID: method + " " + path, Method: method, Path: path, Summary: clip(oneLine(asString(op["summary"])), 100), Line: lineOf(lines, path),
	}
	for _, t := range asList(op["tags"]) {
		if ts := asString(t); ts != "" {
			o.Tags = append(o.Tags, clip(oneLine(ts), 40))
		}
	}
	// Parameters: the path item's, overridden by name and place by the operation's.
	type key struct{ name, in string }
	seen := map[key]map[string]any{}
	var order []key
	for _, set := range [][]any{asList(item["parameters"]), asList(op["parameters"])} {
		for _, raw := range set {
			pm := asMap(r.deref(raw))
			if pm == nil {
				continue
			}
			k := key{asString(pm["name"]), asString(pm["in"])}
			if k.name == "" {
				continue
			}
			if _, dup := seen[k]; !dup {
				order = append(order, k)
			}
			seen[k] = pm
		}
	}
	for _, k := range order {
		p := seen[k]
		switch k.in {
		case "path":
			val, have := r.paramValue(p)
			guessed := false
			if !have {
				val, have, guessed = "1", true, true
			}
			o.PathParams = append(o.PathParams, Param{Name: k.name, Value: val, Have: have, Guessed: guessed})
		case "query":
			if req, _ := p["required"].(bool); !req {
				continue
			}
			val, have := r.paramValue(p)
			o.Query = append(o.Query, Param{Name: k.name, Value: val, Have: have})
		}
	}
	// Security: the operation's own list, else the file-wide one.
	reqs := asList(r.root["security"])
	if own, has := op["security"]; has {
		reqs = asList(own)
	}
	o.Secured = len(reqs) > 0
	scopes := map[string]bool{}
	for _, req := range reqs {
		rm := asMap(req)
		if len(rm) == 0 {
			o.Secured = false // an empty requirement means no login is needed
		}
		for _, sc := range rm {
			for _, s := range asList(sc) {
				if ss := asString(s); ss != "" {
					scopes[ss] = true
				}
			}
		}
	}
	for s := range scopes {
		o.Scopes = append(o.Scopes, clip(oneLine(s), 60))
	}
	sort.Strings(o.Scopes)
	o.Admin = isAdmin(path, o.Tags, o.Scopes)
	if rb := asMap(r.deref(op["requestBody"])); rb != nil {
		o.HasBody = true
		o.Body, o.BodyUnsupported = r.bodyOf(rb)
	}
	return o
}

// lineOf is the 1-based line that first holds text, or 1.
func lineOf(lines []string, text string) int {
	for i, l := range lines {
		if strings.Contains(l, text) {
			return i + 1
		}
	}
	return 1
}

// isAdmin says whether an operation is an admin call by its path, tags or scopes.
func isAdmin(path string, tags, scopes []string) bool {
	for _, seg := range strings.Split(path, "/") {
		if strings.EqualFold(seg, "admin") {
			return true
		}
	}
	for _, t := range tags {
		if strings.EqualFold(t, "admin") {
			return true
		}
	}
	for _, s := range scopes {
		if strings.Contains(strings.ToLower(s), "admin") {
			return true
		}
	}
	return false
}

// paramValue is the value to send for a parameter: example, then default, then
// the first listed value.
func (r *reader) paramValue(p map[string]any) (string, bool) {
	if v, ok := scalar(p["example"]); ok {
		return v, true
	}
	if ex := asMap(p["examples"]); ex != nil {
		for _, k := range sortedKeys(ex) {
			if em := asMap(r.deref(ex[k])); em != nil {
				if v, ok := scalar(em["value"]); ok {
					return v, true
				}
			}
		}
	}
	if s := asMap(r.deref(p["schema"])); s != nil {
		if v, ok := scalar(s["example"]); ok {
			return v, true
		}
		if v, ok := scalar(s["default"]); ok {
			return v, true
		}
		if en := asList(s["enum"]); len(en) > 0 {
			if v, ok := scalar(en[0]); ok {
				return v, true
			}
		}
	}
	return "", false
}

// scalar renders a number, string or boolean example as the text sent.
func scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case bool:
		return strconv.FormatBool(t), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case uint64:
		return strconv.FormatUint(t, 10), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	}
	return "", false
}

// bodyOf is the JSON body sent with a data-changing call. unsupported is true
// when the body is declared in a form the test does not send (a form, a file).
func (r *reader) bodyOf(rb map[string]any) (body string, unsupported bool) {
	content := asMap(rb["content"])
	if mt := asMap(r.deref(content["application/json"])); mt != nil {
		if ex, has := mt["example"]; has && ex != nil {
			if b, err := json.Marshal(ex); err == nil {
				return string(b), false
			}
		}
		if exs := asMap(mt["examples"]); exs != nil {
			for _, k := range sortedKeys(exs) {
				if em := asMap(r.deref(exs[k])); em != nil && em["value"] != nil {
					if b, err := json.Marshal(em["value"]); err == nil {
						return string(b), false
					}
				}
			}
		}
		if sc := asMap(r.deref(mt["schema"])); sc != nil && sc["example"] != nil {
			if b, err := json.Marshal(sc["example"]); err == nil {
				return string(b), false
			}
		}
		return "{}", false
	}
	return "", len(content) > 0
}

// BuildPath is the path and query a request for op carries, under prefix: the
// template's names replaced by the values (percent-encoded), then the required
// query parameters. override replaces the value of named path parameters.
func BuildPath(prefix string, o Op, override map[string]string) string {
	p := o.Path
	for _, pp := range o.PathParams {
		val := pp.Value
		if v, ok := override[pp.Name]; ok {
			val = v
		}
		p = strings.ReplaceAll(p, "{"+pp.Name+"}", url.PathEscape(val))
	}
	out := strings.TrimRight(prefix, "/") + p
	if len(o.Query) > 0 {
		q := url.Values{}
		for _, qp := range o.Query {
			q.Set(qp.Name, qp.Value)
		}
		out += "?" + q.Encode()
	}
	return out
}

// MissingQuery returns the name of the first required query parameter that has
// no value to send, or "".
func MissingQuery(o Op) string {
	for _, q := range o.Query {
		if !q.Have {
			return q.Name
		}
	}
	return ""
}

// clip cuts s to at most n runes.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// oneLine replaces every run of white space (and any control character) with one space.
func oneLine(s string) string {
	var b strings.Builder
	sp := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' || r == ' ' || r == ' ' {
			if !sp {
				b.WriteByte(' ')
			}
			sp = true
			continue
		}
		sp = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
