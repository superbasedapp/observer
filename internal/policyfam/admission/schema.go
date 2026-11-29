package admission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// schema.go is the structured-output check of admission.output (wave 2, lane
// W2-GUARD-WIRE, gap row N4): a JSON Schema the whole released body must
// satisfy, checked in hold mode buffer_all only (the one mode that holds the
// whole body before any of it is released). It is a small validator over a
// documented SUBSET of JSON Schema, with no dependency:
//
//	type                  a type name or a list of them: object, array,
//	                      string, number, integer, boolean, null
//	properties            an object of property name to schema
//	required              a list of property names
//	additionalProperties  false, true or a schema
//	items                 one schema every array element must satisfy
//	enum                  a non-empty list of allowed values (compared by
//	                      their JSON encoding: 1 and 1.0 differ)
//	minLength, maxLength  string length in Unicode code points
//	minItems, maxItems    array length
//	$schema, $id, $comment, title, description, default, examples
//	                      annotations, accepted and ignored
//
// Any other keyword ($ref, pattern, oneOf, minimum, format, ...) is refused
// at lint and at compile, never silently ignored, so a schema never reads as
// stricter than the check that runs. The schema document is at most
// MaxOutputSchemaBytes and MaxOutputSchemaDepth levels deep. A validation
// problem names the JSON path through schema-declared property names and
// array indexes only, never a value or a key the response chose, so a
// problem can be logged and returned without carrying response content.

// Schema limits.
const (
	// MaxOutputSchemaBytes is the largest schema document a policy carries.
	MaxOutputSchemaBytes = 64 << 10
	// MaxOutputSchemaDepth is the deepest a schema nests.
	MaxOutputSchemaDepth = 32
	// maxValidateDepth bounds the response value the validator walks.
	maxValidateDepth = 256
)

// schemaTypes are the JSON Schema type names the validator checks.
var schemaTypes = []string{"array", "boolean", "integer", "null", "number", "object", "string"}

// schemaKeywordRow is one supported keyword and how its value is read into a
// node. A nil compile marks an annotation: accepted, ignored.
type schemaKeywordRow struct {
	name    string
	compile func(n *schemaNode, v any, depth int) error
}

// schemaKeywords is the supported subset, one row per keyword (the table the
// compiler walks and OutputSchemaKeywords lists). Filled by init because the
// compile functions recurse through the table.
var schemaKeywords []schemaKeywordRow

func init() {
	schemaKeywords = schemaKeywordTable()
}

// schemaKeywordTable returns the keyword table.
func schemaKeywordTable() []schemaKeywordRow {
	return []schemaKeywordRow{
		{"type", compileType},
		{"properties", compileProperties},
		{"required", compileRequired},
		{"additionalProperties", compileAdditional},
		{"items", compileItems},
		{"enum", compileEnum},
		{"minLength", compileCount(func(n *schemaNode) **int { return &n.minLength })},
		{"maxLength", compileCount(func(n *schemaNode) **int { return &n.maxLength })},
		{"minItems", compileCount(func(n *schemaNode) **int { return &n.minItems })},
		{"maxItems", compileCount(func(n *schemaNode) **int { return &n.maxItems })},
		{"$schema", nil},
		{"$id", nil},
		{"$comment", nil},
		{"title", nil},
		{"description", nil},
		{"default", nil},
		{"examples", nil},
	}
}

// OutputSchemaKeywords names the supported JSON Schema keywords, sorted (for
// the lint message, the editors and the docs).
func OutputSchemaKeywords() []string {
	out := make([]string, 0, len(schemaKeywords))
	for _, k := range schemaKeywords {
		out = append(out, k.name)
	}
	sort.Strings(out)
	return out
}

// schemaNode is one compiled schema.
type schemaNode struct {
	types      []string
	properties map[string]*schemaNode
	propOrder  []string
	required   []string
	// additional is nil (any property allowed), or allowNone (false), or a
	// schema each property not in properties must satisfy.
	additional *schemaNode
	allowNone  bool
	items      *schemaNode
	enum       []string // canonical JSON encodings
	minLength  *int
	maxLength  *int
	minItems   *int
	maxItems   *int
}

// OutputJSONSchema is a compiled structured-output schema.
type OutputJSONSchema struct {
	root *schemaNode
}

// CompileOutputJSONSchema compiles a schema document in the supported
// subset; an unsupported keyword, a malformed value, an oversize or too
// deep document is an error.
func CompileOutputJSONSchema(raw []byte) (*OutputJSONSchema, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("schema.json is empty")
	}
	if len(raw) > MaxOutputSchemaBytes {
		return nil, fmt.Errorf("schema.json is %d bytes, more than the %d allowed", len(raw), MaxOutputSchemaBytes)
	}
	v, err := decodeOneJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("schema.json is not one JSON document: %w", err)
	}
	root, err := compileSchemaNode(v, 0)
	if err != nil {
		return nil, err
	}
	return &OutputJSONSchema{root: root}, nil
}

// decodeOneJSON decodes exactly one JSON value (numbers kept as
// json.Number), refusing trailing bytes.
func decodeOneJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing bytes after the document")
	}
	return v, nil
}

// compileSchemaNode compiles one schema object.
func compileSchemaNode(v any, depth int) (*schemaNode, error) {
	if depth > MaxOutputSchemaDepth {
		return nil, fmt.Errorf("schema.json nests more than %d levels", MaxOutputSchemaDepth)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("a schema must be a JSON object")
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	n := &schemaNode{}
	for _, k := range keys {
		row := schemaKeywordRow{}
		found := false
		for _, r := range schemaKeywords {
			if r.name == k {
				row, found = r, true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("schema keyword %q is not supported (supported: %s)", k, strings.Join(OutputSchemaKeywords(), ", "))
		}
		if row.compile == nil {
			continue
		}
		if err := row.compile(n, obj[k], depth); err != nil {
			return nil, fmt.Errorf("schema keyword %q: %w", k, err)
		}
	}
	return n, nil
}

func compileType(n *schemaNode, v any, _ int) error {
	var names []string
	switch t := v.(type) {
	case string:
		names = []string{t}
	case []any:
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return errors.New("type lists must hold type names")
			}
			names = append(names, s)
		}
		if len(names) == 0 {
			return errors.New("type list is empty")
		}
	default:
		return errors.New("want a type name or a list of them")
	}
	for _, name := range names {
		known := false
		for _, st := range schemaTypes {
			if st == name {
				known = true
			}
		}
		if !known {
			return fmt.Errorf("unknown type %q (want %s)", name, strings.Join(schemaTypes, "|"))
		}
	}
	n.types = names
	return nil
}

func compileProperties(n *schemaNode, v any, depth int) error {
	obj, ok := v.(map[string]any)
	if !ok {
		return errors.New("want an object of property schemas")
	}
	n.properties = map[string]*schemaNode{}
	for name := range obj {
		n.propOrder = append(n.propOrder, name)
	}
	sort.Strings(n.propOrder)
	for _, name := range n.propOrder {
		c, err := compileSchemaNode(obj[name], depth+1)
		if err != nil {
			return err
		}
		n.properties[name] = c
	}
	return nil
}

func compileRequired(n *schemaNode, v any, _ int) error {
	list, ok := v.([]any)
	if !ok {
		return errors.New("want a list of property names")
	}
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			return errors.New("want a list of property names")
		}
		n.required = append(n.required, s)
	}
	return nil
}

func compileAdditional(n *schemaNode, v any, depth int) error {
	switch t := v.(type) {
	case bool:
		n.allowNone = !t
		return nil
	case map[string]any:
		c, err := compileSchemaNode(t, depth+1)
		if err != nil {
			return err
		}
		n.additional = c
		return nil
	default:
		return errors.New("want true, false or a schema")
	}
}

func compileItems(n *schemaNode, v any, depth int) error {
	c, err := compileSchemaNode(v, depth+1)
	if err != nil {
		return err
	}
	n.items = c
	return nil
}

func compileEnum(n *schemaNode, v any, _ int) error {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return errors.New("want a non-empty list of values")
	}
	for _, e := range list {
		enc, err := json.Marshal(e)
		if err != nil {
			return err
		}
		n.enum = append(n.enum, string(enc))
	}
	return nil
}

// compileCount reads a non-negative integer keyword into the field at.
func compileCount(at func(*schemaNode) **int) func(*schemaNode, any, int) error {
	return func(n *schemaNode, v any, _ int) error {
		num, ok := v.(json.Number)
		if !ok {
			return errors.New("want a non-negative integer")
		}
		i, err := strconv.Atoi(num.String())
		if err != nil || i < 0 {
			return errors.New("want a non-negative integer")
		}
		*at(n) = &i
		return nil
	}
}

// Validate checks a whole response body against the schema: ok, or the
// first problem found. The body must be exactly one JSON document
// (surrounding whitespace allowed). problem names a path and a rule, never a
// value (see the file comment).
func (s *OutputJSONSchema) Validate(body string) (ok bool, problem string) {
	if s == nil || s.root == nil {
		return true, ""
	}
	v, err := decodeOneJSON([]byte(body))
	if err != nil {
		return false, "$: the response is not one JSON document"
	}
	if p := s.root.validate(v, "$", 0); p != "" {
		return false, p
	}
	return true, ""
}

// validate returns the first problem of v against n at path, "" when none.
func (n *schemaNode) validate(v any, path string, depth int) string {
	if depth > maxValidateDepth {
		return path + ": the value nests deeper than the validator checks"
	}
	if len(n.types) > 0 && !typeMatches(n.types, v) {
		return fmt.Sprintf("%s: want type %s", path, strings.Join(n.types, " or "))
	}
	if len(n.enum) > 0 {
		enc, err := json.Marshal(v)
		if err != nil || !containsString(n.enum, string(enc)) {
			return path + ": not one of the enum values"
		}
	}
	switch t := v.(type) {
	case string:
		return n.validateString(t, path)
	case []any:
		return n.validateArray(t, path, depth)
	case map[string]any:
		return n.validateObject(t, path, depth)
	}
	return ""
}

// validateString checks a string's rune length against minLength and
// maxLength.
func (n *schemaNode) validateString(t, path string) string {
	l := utf8.RuneCountInString(t)
	if n.minLength != nil && l < *n.minLength {
		return fmt.Sprintf("%s: shorter than minLength %d", path, *n.minLength)
	}
	if n.maxLength != nil && l > *n.maxLength {
		return fmt.Sprintf("%s: longer than maxLength %d", path, *n.maxLength)
	}
	return ""
}

// validateArray checks an array's length against minItems and maxItems,
// then each item against items in order.
func (n *schemaNode) validateArray(t []any, path string, depth int) string {
	if n.minItems != nil && len(t) < *n.minItems {
		return fmt.Sprintf("%s: fewer items than minItems %d", path, *n.minItems)
	}
	if n.maxItems != nil && len(t) > *n.maxItems {
		return fmt.Sprintf("%s: more items than maxItems %d", path, *n.maxItems)
	}
	if n.items != nil {
		for i, e := range t {
			if p := n.items.validate(e, fmt.Sprintf("%s[%d]", path, i), depth+1); p != "" {
				return p
			}
		}
	}
	return ""
}

// validateObject checks an object's required properties, then its declared
// properties in declaration order, then its undeclared ones in sorted order.
func (n *schemaNode) validateObject(t map[string]any, path string, depth int) string {
	for _, r := range n.required {
		if _, ok := t[r]; !ok {
			return fmt.Sprintf("%s: missing required property %q", path, r)
		}
	}
	for _, name := range n.propOrder {
		if e, ok := t[name]; ok {
			if p := n.properties[name].validate(e, path+"."+name, depth+1); p != "" {
				return p
			}
		}
	}
	if n.allowNone || n.additional != nil {
		return n.validateAdditional(t, path, depth)
	}
	return ""
}

// validateAdditional checks an object's undeclared properties, in sorted
// order, against allowNone or the additionalProperties schema.
func (n *schemaNode) validateAdditional(t map[string]any, path string, depth int) string {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, declared := n.properties[k]; declared {
			continue
		}
		if n.allowNone {
			return path + ": has a property the schema does not allow"
		}
		if p := n.additional.validate(t[k], path+".<additional>", depth+1); p != "" {
			return p
		}
	}
	return ""
}

// typeMatches reports whether v has one of the named JSON types.
func typeMatches(types []string, v any) bool {
	for _, t := range types {
		switch t {
		case "null":
			if v == nil {
				return true
			}
		case "boolean":
			if _, ok := v.(bool); ok {
				return true
			}
		case "string":
			if _, ok := v.(string); ok {
				return true
			}
		case "array":
			if _, ok := v.([]any); ok {
				return true
			}
		case "object":
			if _, ok := v.(map[string]any); ok {
				return true
			}
		case "number":
			if _, ok := v.(json.Number); ok {
				return true
			}
		case "integer":
			if num, ok := v.(json.Number); ok {
				f, err := strconv.ParseFloat(num.String(), 64)
				if err == nil && !math.IsInf(f, 0) && f == math.Trunc(f) {
					return true
				}
			}
		}
	}
	return false
}

// containsString reports whether xs holds s.
func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
