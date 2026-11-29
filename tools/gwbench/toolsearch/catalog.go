package toolsearch

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// TokenizerVersion names the token rule (the gateway's own estimator).
const TokenizerVersion = "sbo-bytes4-v1" //nolint:gosec // G101 false positive: a tokenizer rule version label, not a credential

// The committed fixture and virtual descriptors (see the generator and
// virtual_tools.json).
var (
	//go:embed testdata/catalog508.json
	catalog508 []byte
	//go:embed testdata/virtual_tools.json
	virtualToolsJSON []byte
)

// FixtureName is the committed fixture's file name.
const FixtureName = "catalog508.json"

// Catalog508 returns the committed 508-descriptor fixture's bytes.
func Catalog508() []byte { return append([]byte(nil), catalog508...) }

// Descriptor is one MCP tool descriptor (a tools_json entry, or a tools/list
// entry).
type Descriptor struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// ParseDescriptors parses a JSON array of tool descriptors: entries without a
// name are skipped, input schemas compacted, a null schema is absent. Empty
// input or null is no descriptors.
func ParseDescriptors(raw []byte) ([]Descriptor, error) {
	out := []Descriptor{}
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return out, nil
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("toolsearch: descriptors: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, errors.New("toolsearch: descriptors: not a JSON array")
	}
	for dec.More() {
		var d Descriptor
		if err := dec.Decode(&d); err != nil {
			return nil, fmt.Errorf("toolsearch: descriptors: %w", err)
		}
		if d.Name == "" {
			continue
		}
		d.InputSchema = compactSchema(d.InputSchema)
		out = append(out, d)
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("toolsearch: descriptors: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("toolsearch: descriptors: data after the array")
	}
	return out, nil
}

func compactSchema(s json.RawMessage) json.RawMessage {
	t := bytes.TrimSpace(s)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, t); err != nil {
		return append(json.RawMessage(nil), s...)
	}
	return json.RawMessage(buf.Bytes())
}

// modelDescriptor is the model-facing projection the token rule counts.
type modelDescriptor struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// Tokens is the token estimate of b: ceil(len(b)/4), 0 for none.
func Tokens(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	return int64((len(b) + 3) / 4)
}

// modelTokens is Tokens of a projection's JSON, its inputSchema compacted
// when present (a schema that does not compact, or a JSON null, is kept as
// given, exactly as the gateway's estimator does).
func modelTokens(m modelDescriptor) (int64, error) {
	if len(m.InputSchema) > 0 {
		var buf bytes.Buffer
		if json.Compact(&buf, m.InputSchema) == nil {
			m.InputSchema = buf.Bytes()
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return 0, fmt.Errorf("toolsearch: %s: %w", m.Name, err)
	}
	return Tokens(b), nil
}

// DescriptorTokens is one tool's schema tokens: Tokens of the compact JSON of
// {name, description, inputSchema}.
func DescriptorTokens(d Descriptor) (int64, error) {
	return modelTokens(modelDescriptor{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
}

// CatalogTokensJSON is a tools_json (or tools/list) array's schema tokens per
// turn: DescriptorTokens summed over the named tools, one per name (the last
// of a repeated name). It is the gateway's estimator rewritten
// (cost.CatalogFromToolsJSON(raw).Total()), rule for rule.
func CatalogTokensJSON(raw []byte) (int64, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return 0, nil
	}
	var tools []modelDescriptor
	if err := json.Unmarshal(raw, &tools); err != nil {
		return 0, fmt.Errorf("toolsearch: catalogue: %w", err)
	}
	per := make(map[string]int64, len(tools))
	for _, t := range tools {
		if t.Name == "" {
			continue
		}
		n, err := modelTokens(t)
		if err != nil {
			return 0, err
		}
		per[t.Name] = n
	}
	var total int64
	for _, n := range per {
		total += n
	}
	return total, nil
}

// VirtualDescriptors returns the three virtual tools' descriptors
// (search_tools, call_tool, execute_code), a byte-identical copy of the
// gateway's (the gateway's tests compare them to virtual_tools.json).
func VirtualDescriptors() (map[string]Descriptor, error) {
	ds, err := ParseDescriptors(virtualToolsJSON)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Descriptor, len(ds))
	for _, d := range ds {
		out[d.Name] = d
	}
	for _, n := range []string{ToolSearchTools, ToolCallTool, ToolExecuteCode} {
		if _, ok := out[n]; !ok {
			return nil, fmt.Errorf("toolsearch: virtual_tools.json lacks %s", n)
		}
	}
	return out, nil
}

// The virtual tool names and the catalogue modes.
const (
	ToolSearchTools = "search_tools"
	ToolCallTool    = "call_tool"
	ToolExecuteCode = "execute_code"

	ModeFull   = "full"
	ModeSearch = "search"
	ModeCode   = "code"
)

// modeVirtual is the mode table: the virtual tools each mode lists.
var modeVirtual = map[string][]string{
	ModeFull:   nil,
	ModeSearch: {ToolSearchTools, ToolCallTool},
	ModeCode:   {ToolSearchTools, ToolExecuteCode},
}
