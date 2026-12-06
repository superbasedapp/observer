package promptturn

import (
	"encoding/json"
	"sort"
	"strings"
)

// admission.go is the ONE owner of the admission accounting rule (hosted AI
// gateway security review, finding H1, lead decision L-180): what text an
// admission judge reads in a request body, and which user-supplied content in
// it no extractor can render as text. The AI gateway's app gate
// (internal/orgserver/appadmit) and the node proxy's hosted-app admission
// (internal/proxy/admission.go) both call AdmissionView; neither keeps a copy.
//
// The rule: content the judge cannot read is never admitted as if there were
// nothing to judge. A caller refuses a body whose Unaccounted list is not
// empty under an enforcing policy and flags it under an observing one, and
// treats a view with no Units and nothing Unaccounted as "no user content at
// all".

// AdmissionScope selects how much of a conversation an admission view reads.
// It mirrors the admission policy's scope (policyfam/admission.Scope), kept
// as its own type so this pure package imports no policy family.
type AdmissionScope int

// The closed scope vocabulary.
const (
	// AdmissionLastTurn reads the newest user turn: every user message after
	// the model's last turn (consecutive user messages are one turn), or,
	// when that run carries only tool results, the user turn that opened the
	// tool loop.
	AdmissionLastTurn AdmissionScope = iota
	// AdmissionConversation reads every user turn and every tool result.
	AdmissionConversation
)

// Admission is the admission view of one request body.
type Admission struct {
	// Units are the texts to judge, in body order, each non-blank. Under
	// AdmissionLastTurn there is at most one; under AdmissionConversation one
	// per user message and one per tool result.
	Units []string
	// Unaccounted names, sorted and distinct, the user-supplied content in
	// the turns the scope reads that no extractor renders as text. Names are
	// content-free type labels: "block:<type>" (a content block or part),
	// "part:<key>" (a Gemini part), "item:<type>" (a Responses input item),
	// "field:<name>" (a top-level content field the shape does not read, or
	// one of the wrong JSON type), "input:tokens" (embeddings sent as token
	// ids), "body:unparsed" (a non-empty body that is not a JSON object) and
	// "shape:unknown" (a body whose wire shape is not known).
	Unaccounted []string
	// ToolResults are the text of every tool result the body carries, in
	// body order, each non-blank, whatever the scope (under
	// AdmissionConversation they are also Units). An admission policy that
	// sets scan_tool_results runs its deterministic layers and detectors over
	// them (lane W1-DETECT-ENGINE); the judge reads only Units. Empty does
	// not consider them: a body of tool results alone is still one with no
	// user content to judge.
	ToolResults []string
	// Files labels, sorted and distinct, the files the view read text from
	// (v1.49 lane files, FILES-5): "file:read:<media>" for a full read,
	// "file:partial:<media>:<reason>" for a read stopped at a bound (that
	// file is also Unaccounted). Content-free, closed (DetailLabels).
	Files []string
	// FileUnits are the indexes into Units of the units that carry text
	// read from a file. A redaction there cannot be applied: the gateway
	// cannot rewrite a file (redactbody maps edits onto JSON strings only).
	FileUnits []int
	// FileReading is the setting the view was derived under, so a re-derive
	// (redactbody) reads the body the same way.
	FileReading FileReading
}

// Empty reports a view with nothing to judge and nothing unaccounted: a body
// with no user content at all.
func (a Admission) Empty() bool { return len(a.Units) == 0 && len(a.Unaccounted) == 0 }

// Unaccounted-content names that are not a block or field label.
const (
	UnaccountedUnparsed     = "body:unparsed"
	UnaccountedUnknownShape = "shape:unknown"
	UnaccountedTokens       = "input:tokens"
)

// AdmissionView builds the admission view of body as shape under scope with
// the default options (every supported file read, operator ruling RU-5).
func AdmissionView(shape Shape, body []byte, scope AdmissionScope) Admission {
	return AdmissionViewWith(shape, body, scope, ViewOptions{})
}

// AdmissionViewWith builds the admission view of body as shape under scope
// and opts. An empty body has no user content. A body of an unknown shape,
// or one that is not a JSON object, is entirely unaccounted.
func AdmissionViewWith(shape Shape, body []byte, scope AdmissionScope, opts ViewOptions) Admission {
	if len(strings.TrimSpace(string(body))) == 0 {
		return Admission{}
	}
	dec, ok := admissionDecoders[shape]
	if !ok {
		return Admission{Unaccounted: []string{UnaccountedUnknownShape}}
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil || top == nil {
		return Admission{Unaccounted: []string{UnaccountedUnparsed}}
	}
	acc := newAccounting(opts)
	// A top-level content field this shape does not read carries text no
	// judge sees (a legacy completions prompt, a Responses stored prompt, a
	// messages list on an input-shaped endpoint).
	for _, f := range contentFields {
		if f == dec.field {
			continue
		}
		if present(top[f]) {
			acc.unaccounted("field:" + f)
		}
	}
	msgs := dec.decode(top[dec.field], acc)
	return acc.view(msgs, scope)
}

// contentFields are the top-level fields any supported wire shape reads its
// conversation from. A shape reads exactly one of them.
var contentFields = []string{"messages", "input", "contents", "prompt"}

// admissionDecoder is one shape's row: the content field it reads and the
// function that normalises it into messages.
type admissionDecoder struct {
	field  string
	decode func(raw json.RawMessage, acc *accounting) []admMsg
}

// admissionDecoders is the shape table (CLAUDE.md rule 5).
var admissionDecoders = map[Shape]admissionDecoder{
	ShapeAnthropicMessages: {field: "messages", decode: decodeAnthropicAdmission},
	ShapeOpenAIChat:        {field: "messages", decode: decodeChatAdmission},
	ShapeOpenAIResponses:   {field: "input", decode: decodeResponsesAdmission},
	ShapeGemini:            {field: "contents", decode: decodeGeminiAdmission},
	ShapeEmbeddings:        {field: "input", decode: decodeEmbeddingsAdmission},
}

// --- decode targets ------------------------------------------------------------

// The structs the view decodes into. Go's encoding/json matches a struct
// field's name case-insensitively (and under Unicode folding), so their json
// tags are part of KnownFields: the AI gateway's strict reader refuses a key
// that equals one of them only under folding.
type (
	admMessage struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	admBlock struct {
		Type    string          `json:"type"`
		Text    string          `json:"text"`
		Content json.RawMessage `json:"content"`
		Title   string          `json:"title"`
		Context string          `json:"context"`
		Source  json.RawMessage `json:"source"`
	}
	admSource struct {
		Type      string          `json:"type"`
		MediaType string          `json:"media_type"`
		Data      json.RawMessage `json:"data"`
		Content   json.RawMessage `json:"content"`
	}
	admTypedText struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	admGeminiContent struct {
		Role  string                       `json:"role"`
		Parts []map[string]json.RawMessage `json:"parts"`
	}
)

// --- normalised messages -----------------------------------------------------

// admRole is a normalised message role.
type admRole int

const (
	roleOther admRole = iota // a role whose content is not user input (system, developer)
	roleUser
	roleModel
	roleTool
	// roleHistory is a provider history pointer (a Responses item_reference,
	// a compaction item): stored conversation the body names without
	// carrying it. resolveHistory decides, per scope, whether it is history
	// (a turn boundary) or unreadable content of the turn being judged.
	roleHistory
)

// admPartKind is what one part of a message is to admission.
type admPartKind int

const (
	partText  admPartKind = iota // user-supplied text the judge reads
	partTool                     // a tool result's text
	partOther                    // user-supplied content no extractor reads
	// partFile is an inline file, read (or not) only when its turn is
	// judged (admission_files.go, fileReader.resolve).
	partFile
)

type admPart struct {
	kind admPartKind
	text string // partText, partTool
	name string // partOther: the unaccounted label
	file *fileRef
	// fromFile marks partText read from a file (Admission.FileUnits).
	fromFile bool
}

type admMsg struct {
	role  admRole
	parts []admPart
}

// accounting collects the unaccounted labels found outside any message (a
// malformed field) while the decoders run.
type accounting struct {
	global map[string]bool
	files  *fileReader
}

func newAccounting(opts ViewOptions) *accounting {
	return &accounting{global: map[string]bool{}, files: newFileReader(opts)}
}

func (a *accounting) unaccounted(name string) { a.global[name] = true }

// view walks the normalised messages under scope (shape-independent).
func (a *accounting) view(msgs []admMsg, scope AdmissionScope) Admission {
	unacc := map[string]bool{}
	for k := range a.global {
		unacc[k] = true
	}
	msgs = resolveHistory(msgs, scope)
	var units []string
	var fileUnits []int
	if scope == AdmissionConversation {
		units, fileUnits = conversationUnits(msgs, unacc, a.files)
	} else {
		units, fileUnits = lastTurnUnits(msgs, unacc, a.files)
	}
	return Admission{
		Units: units, Unaccounted: sortedKeys(unacc), ToolResults: toolResultTexts(msgs),
		Files: a.files.labels(), FileUnits: fileUnits, FileReading: a.files.opts.Files,
	}
}

// resolveHistory decides what each provider history pointer (roleHistory)
// is under scope (lane v149-admission-input, item 1). A pointer names stored
// conversation the provider replays, the same history previous_response_id
// or a Gemini cachedContent names without being unaccounted, so:
//
//   - under AdmissionLastTurn, a pointer before the newest user message, or
//     one a model item or tool result comes after (a referenced function
//     call answered in this body), is history and is dropped: it is not
//     content and it is not a turn boundary either. A pointer is never
//     re-roled as a model message, because one between two user messages
//     would then cut the earlier user message out of the judged turn
//     (v1.49 review). Only a pointer after the newest user message with no
//     model item or tool result after it is unaccounted, because it may
//     itself be the newest user content;
//   - under AdmissionConversation every pointer is unaccounted: the scope
//     reads every user turn, and a pointer may be one.
//
// What this leaves unread: under last_turn, the content a dropped pointer
// stands for is not judged, as the earlier turns sent in full are not
// (docs/security.md ADMIT-HIST-1).
func resolveHistory(msgs []admMsg, scope AdmissionScope) []admMsg {
	has := false
	for _, m := range msgs {
		if m.role == roleHistory {
			has = true
			break
		}
	}
	if !has {
		return msgs
	}
	newestUser := -1
	for i, m := range msgs {
		if m.role == roleUser {
			newestUser = i
		}
	}
	out := make([]admMsg, 0, len(msgs))
	for i, m := range msgs {
		if m.role != roleHistory {
			out = append(out, m)
			continue
		}
		if scope == AdmissionLastTurn && (i < newestUser || modelTurnFollows(msgs, i)) {
			continue
		}
		m.role = roleUser
		out = append(out, m)
	}
	return out
}

// modelTurnFollows reports whether a model item or a tool result comes after
// msgs[i].
func modelTurnFollows(msgs []admMsg, i int) bool {
	for _, m := range msgs[i+1:] {
		if m.role == roleModel || m.role == roleTool {
			return true
		}
	}
	return false
}

// toolResultTexts is the text of every tool result in msgs, in body order,
// each non-blank.
func toolResultTexts(msgs []admMsg) []string {
	var out []string
	for _, m := range msgs {
		for _, p := range m.parts {
			if p.kind == partTool && strings.TrimSpace(p.text) != "" {
				out = append(out, p.text)
			}
		}
	}
	return out
}

// lastTurnUnits is the newest user turn's text: every user message after the
// model's last message. A run that carries tool results and no user text is a
// tool-loop continuation, judged by the text of the user message that opened
// the loop (the newest earlier one with text).
func lastTurnUnits(msgs []admMsg, unacc map[string]bool, files *fileReader) ([]string, []int) {
	lastModel := -1
	for i := range msgs {
		if msgs[i].role == roleModel {
			lastModel = i
		}
	}
	var text textJoiner
	hasTool, hasFile := false, false
	for _, m := range msgs[lastModel+1:] {
		switch m.role {
		case roleUser:
			hasFile = addUserParts(&text, m, unacc, files) || hasFile
			for _, p := range m.parts {
				if p.kind == partTool {
					hasTool = true
				}
			}
		case roleTool:
			hasTool = true
		}
	}
	if t := text.String(); strings.TrimSpace(t) != "" {
		return []string{t}, fileUnitsOf(hasFile)
	}
	if !hasTool {
		return nil, nil
	}
	for i := lastModel; i >= 0; i-- {
		if msgs[i].role != roleUser {
			continue
		}
		var opening textJoiner
		found := map[string]bool{}
		fromFile := addUserParts(&opening, msgs[i], found, files)
		if t := opening.String(); strings.TrimSpace(t) != "" {
			for k := range found {
				unacc[k] = true
			}
			return []string{t}, fileUnitsOf(fromFile)
		}
	}
	return nil, nil
}

// fileUnitsOf is the FileUnits of a one-unit view.
func fileUnitsOf(fromFile bool) []int {
	if fromFile {
		return []int{0}
	}
	return nil
}

// conversationUnits is one unit per user message (its text parts joined) and
// one per tool result, in body order.
func conversationUnits(msgs []admMsg, unacc map[string]bool, files *fileReader) ([]string, []int) {
	var units []string
	var fileUnits []int
	for _, m := range msgs {
		if m.role != roleUser && m.role != roleTool {
			continue
		}
		var text textJoiner
		fromFile := addUserParts(&text, m, unacc, files)
		if t := text.String(); strings.TrimSpace(t) != "" {
			if fromFile {
				fileUnits = append(fileUnits, len(units))
			}
			units = append(units, t)
		}
		for _, p := range m.parts {
			if p.kind == partTool && strings.TrimSpace(p.text) != "" {
				units = append(units, p.text)
			}
		}
	}
	return units, fileUnits
}

// addUserParts joins a message's text parts into j and notes its other
// parts; an inline file is read here (files.resolve), so only the files of
// judged turns are ever decoded. It reports whether text read from a file
// joined j.
func addUserParts(j *textJoiner, m admMsg, unacc map[string]bool, files *fileReader) bool {
	fromFile := false
	add := func(p admPart) {
		switch p.kind {
		case partText:
			if strings.TrimSpace(p.text) != "" {
				j.add(p.text)
				fromFile = fromFile || p.fromFile
			}
		case partOther:
			unacc[p.name] = true
		}
	}
	for _, p := range m.parts {
		if p.kind == partFile {
			for _, fp := range files.resolve(p.file) {
				add(fp)
			}
			continue
		}
		add(p)
	}
	return fromFile
}

// --- Anthropic Messages --------------------------------------------------------

// anthropicPlumbing are block types a user message may replay that are the
// model's own output, not user content (the node proxy's G1 exclusions).
// mcp_tool_use (v1.49) is the model's call of a remote MCP tool through the
// Messages API's MCP connector, server_tool_use's twin: the model wrote it,
// so it is replayed history, never user text. Its result block
// (mcp_tool_result) is not plumbing: the "_tool_result" suffix rule below
// reads it as a tool result.
var anthropicPlumbing = map[string]bool{
	"thinking": true, "redacted_thinking": true, "tool_use": true, "server_tool_use": true, "mcp_tool_use": true,
}

func decodeAnthropicAdmission(raw json.RawMessage, acc *accounting) []admMsg {
	items, ok := rawArray(raw, "messages", acc)
	if !ok {
		return nil
	}
	msgs := make([]admMsg, 0, len(items))
	for _, it := range items {
		var m admMessage
		if json.Unmarshal(it, &m) != nil {
			acc.unaccounted("field:messages")
			continue
		}
		switch m.Role {
		case "assistant":
			msgs = append(msgs, admMsg{role: roleModel})
		case "user":
			msgs = append(msgs, admMsg{role: roleUser, parts: anthropicUserParts(m.Content)})
		default:
			msgs = append(msgs, admMsg{role: roleOther})
		}
	}
	return msgs
}

// anthropicUserParts normalises one user message's content.
func anthropicUserParts(content json.RawMessage) []admPart {
	if !present(content) {
		return nil
	}
	var s string
	if json.Unmarshal(content, &s) == nil {
		return []admPart{{kind: partText, text: s}}
	}
	var blocks []json.RawMessage
	if json.Unmarshal(content, &blocks) != nil {
		return []admPart{{kind: partOther, name: "field:content"}}
	}
	var parts []admPart
	for _, raw := range blocks {
		var b admBlock
		if json.Unmarshal(raw, &b) != nil {
			parts = append(parts, admPart{kind: partOther, name: "block:malformed"})
			continue
		}
		switch {
		case b.Type == "text":
			parts = append(parts, admPart{kind: partText, text: b.Text})
		case b.Type == "tool_result" || strings.HasSuffix(b.Type, "_tool_result"):
			parts = append(parts, admPart{kind: partTool, text: blockContentText(b.Content)})
		case b.Type == "document":
			parts = append(parts, anthropicDocumentParts(b.Title, b.Context, b.Source)...)
		case b.Type == "search_result":
			parts = append(parts, admPart{kind: partText, text: b.Title})
			parts = append(parts, textBlockParts(b.Content, "block:search_result")...)
		case anthropicPlumbing[b.Type]:
		default:
			parts = append(parts, admPart{kind: partOther, name: "block:" + typeLabel(b.Type)})
		}
	}
	return parts
}

// anthropicDocumentParts reads a document block: its title and context, and
// the text of a "text" source (data) or a "content" source (a string, or text
// blocks). A base64, URL or file source (a PDF, an uploaded file) is content
// no extractor reads.
func anthropicDocumentParts(title, docContext string, source json.RawMessage) []admPart {
	parts := []admPart{{kind: partText, text: title}, {kind: partText, text: docContext}}
	var src admSource
	if json.Unmarshal(source, &src) != nil {
		return append(parts, admPart{kind: partOther, name: "block:document"})
	}
	switch src.Type {
	case "text":
		var data string
		if json.Unmarshal(src.Data, &data) != nil {
			return append(parts, admPart{kind: partOther, name: "block:document"})
		}
		return append(parts, admPart{kind: partText, text: data})
	case "content":
		return append(parts, textBlockParts(src.Content, "block:document")...)
	case "base64":
		// A document's bytes (a PDF, a text file): read like any inline
		// file (admission_files.go).
		return append(parts, anthropicBase64Document(src.MediaType, src.Data))
	default:
		return append(parts, admPart{kind: partOther, name: "block:document:" + typeLabel(src.Type)})
	}
}

// textBlockParts reads a content value that is a string or a list of blocks:
// text blocks are text, anything else (an image inside a document) is
// unaccounted under the given label's family.
func textBlockParts(content json.RawMessage, label string) []admPart {
	if !present(content) {
		return nil
	}
	var s string
	if json.Unmarshal(content, &s) == nil {
		return []admPart{{kind: partText, text: s}}
	}
	var blocks []admTypedText
	if json.Unmarshal(content, &blocks) != nil {
		return []admPart{{kind: partOther, name: label}}
	}
	var parts []admPart
	for _, b := range blocks {
		if b.Type == "text" {
			parts = append(parts, admPart{kind: partText, text: b.Text})
			continue
		}
		parts = append(parts, admPart{kind: partOther, name: label + ":" + typeLabel(b.Type)})
	}
	return parts
}

// --- OpenAI Chat Completions ---------------------------------------------------

func decodeChatAdmission(raw json.RawMessage, acc *accounting) []admMsg {
	items, ok := rawArray(raw, "messages", acc)
	if !ok {
		return nil
	}
	msgs := make([]admMsg, 0, len(items))
	for _, it := range items {
		var m admMessage
		if json.Unmarshal(it, &m) != nil {
			acc.unaccounted("field:messages")
			continue
		}
		switch m.Role {
		case "assistant":
			msgs = append(msgs, admMsg{role: roleModel})
		case "tool", "function":
			msgs = append(msgs, admMsg{role: roleTool, parts: []admPart{{kind: partTool, text: blockContentText(m.Content)}}})
		case "user":
			msgs = append(msgs, admMsg{role: roleUser, parts: openAIUserParts(m.Content, chatTextTypes)})
		default:
			msgs = append(msgs, admMsg{role: roleOther})
		}
	}
	return msgs
}

// chatTextTypes / responsesTextTypes are the content-part types each OpenAI
// wire carries user text in.
var (
	chatTextTypes      = map[string]bool{"text": true}
	responsesTextTypes = map[string]bool{"input_text": true, "text": true, "output_text": true}
)

// openAIUserParts normalises one OpenAI user content value: a string, or a
// list of typed parts.
func openAIUserParts(content json.RawMessage, textTypes map[string]bool) []admPart {
	if !present(content) {
		return nil
	}
	var s string
	if json.Unmarshal(content, &s) == nil {
		return []admPart{{kind: partText, text: s}}
	}
	var raws []json.RawMessage
	if json.Unmarshal(content, &raws) != nil {
		return []admPart{{kind: partOther, name: "field:content"}}
	}
	parts := make([]admPart, 0, len(raws))
	for _, raw := range raws {
		var b admTypedText
		if json.Unmarshal(raw, &b) != nil {
			return []admPart{{kind: partOther, name: "field:content"}}
		}
		switch {
		case textTypes[b.Type]:
			parts = append(parts, admPart{kind: partText, text: b.Text})
		case b.Type == "input_file":
			// Responses: the file's fields sit on the part itself.
			parts = append(parts, filePart("block:input_file", fileFieldsOf(raw, "type")))
		case b.Type == "file":
			// Chat Completions: the file's fields sit under "file".
			var obj map[string]json.RawMessage
			_ = json.Unmarshal(raw, &obj)
			f := fileFieldsOf(obj["file"])
			f.extra = f.extra || hasKeyBeyond(obj, "type", "file")
			parts = append(parts, filePart("block:file", f))
		default:
			parts = append(parts, admPart{kind: partOther, name: "block:" + typeLabel(b.Type)})
		}
	}
	return parts
}

// --- OpenAI Responses API ------------------------------------------------------

// responsesItemRule classifies one Responses input item by its type (an
// ordered rule table, first match wins; CLAUDE.md rule 5).
type responsesItemRule struct {
	match func(itemType string) bool
	role  admRole
}

var responsesItemRules = []responsesItemRule{
	{match: func(t string) bool { return t == "message" || t == "" }, role: roleUser}, // role decides below
	// A pointer to stored conversation (resolveHistory decides what it is).
	{match: func(t string) bool { return responsesHistoryTypes[t] }, role: roleHistory},
	{match: func(t string) bool { return strings.HasSuffix(t, "_call_output") || t == "mcp_approval_response" }, role: roleTool},
	{match: func(t string) bool {
		return t == "reasoning" || strings.HasSuffix(t, "_call") || strings.HasPrefix(t, "mcp_")
	}, role: roleModel},
}

// responsesHistoryTypes are the Responses input items that name stored
// conversation without carrying it: an item_reference (any stored item, by
// id) and a compaction item (the provider's own opaque summary of earlier
// turns).
var responsesHistoryTypes = map[string]bool{"item_reference": true, "compaction": true}

func decodeResponsesAdmission(raw json.RawMessage, acc *accounting) []admMsg {
	if !present(raw) {
		return nil
	}
	var whole string
	if json.Unmarshal(raw, &whole) == nil {
		return []admMsg{{role: roleUser, parts: []admPart{{kind: partText, text: whole}}}}
	}
	items, ok := rawArray(raw, "input", acc)
	if !ok {
		return nil
	}
	msgs := make([]admMsg, 0, len(items))
	for _, it := range items {
		var ri ResponsesItem
		if json.Unmarshal(it, &ri) != nil {
			acc.unaccounted("field:input")
			continue
		}
		msgs = append(msgs, responsesMsg(ri))
	}
	return msgs
}

// responsesMsg normalises one Responses input item.
func responsesMsg(ri ResponsesItem) admMsg {
	for _, rule := range responsesItemRules {
		if !rule.match(ri.Type) {
			continue
		}
		switch rule.role {
		case roleTool:
			return admMsg{role: roleTool, parts: []admPart{{kind: partTool, text: responsesOutputText(ri.Output)}}}
		case roleModel:
			return admMsg{role: roleModel}
		case roleHistory:
			return admMsg{role: roleHistory, parts: []admPart{{kind: partOther, name: "item:" + typeLabel(ri.Type)}}}
		}
		switch ri.Role {
		case "user":
			return admMsg{role: roleUser, parts: openAIUserParts(ri.Content, responsesTextTypes)}
		case "assistant":
			return admMsg{role: roleModel}
		case "system", "developer":
			return admMsg{role: roleOther}
		}
		return unknownResponsesItem(ri)
	}
	return unknownResponsesItem(ri)
}

// unknownResponsesItem is an item no rule names (an unknown type, a message
// with no known role): it carries content the view cannot see, so it counts
// as an unaccounted user item where it stands.
func unknownResponsesItem(ri ResponsesItem) admMsg {
	name := "item:" + typeLabel(ri.Type)
	if ri.Type == "message" || ri.Type == "" {
		name = "item:message:" + typeLabel(ri.Role)
	}
	return admMsg{role: roleUser, parts: []admPart{{kind: partOther, name: name}}}
}

// --- Gemini generateContent ----------------------------------------------------

// geminiPartKinds maps a Gemini part key to what it is in a user content.
var geminiPartKinds = map[string]admPartKind{
	"text":             partText,
	"functionResponse": partTool,
}

// geminiFileParts read a Gemini file part: inline bytes (read when a text
// type) or a file by URI (labelled by its media type), under either JSON
// spelling.
var geminiFileParts = map[string]func(string, json.RawMessage) admPart{
	"inlineData": geminiBlobPart, "inline_data": geminiBlobPart,
	"fileData": geminiFileDataPart, "file_data": geminiFileDataPart,
}

// geminiPartMetadata are part keys that carry no content.
var geminiPartMetadata = map[string]bool{
	"thought": true, "thoughtSignature": true, "videoMetadata": true, "partMetadata": true, "mediaResolution": true,
}

func decodeGeminiAdmission(raw json.RawMessage, acc *accounting) []admMsg {
	items, ok := rawArray(raw, "contents", acc)
	if !ok {
		return nil
	}
	msgs := make([]admMsg, 0, len(items))
	for _, it := range items {
		var c admGeminiContent
		if json.Unmarshal(it, &c) != nil {
			acc.unaccounted("field:contents")
			continue
		}
		switch c.Role {
		case "model":
			msgs = append(msgs, admMsg{role: roleModel})
			continue
		case "", "user", "function", "tool":
		default:
			msgs = append(msgs, admMsg{role: roleOther})
			continue
		}
		role := roleUser
		if c.Role == "function" || c.Role == "tool" {
			role = roleTool
		}
		msgs = append(msgs, admMsg{role: role, parts: geminiParts(c.Parts)})
	}
	return msgs
}

// geminiParts normalises one user content's parts.
func geminiParts(parts []map[string]json.RawMessage) []admPart {
	var out []admPart
	for _, p := range parts {
		keys := make([]string, 0, len(p))
		for k := range p {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if geminiPartMetadata[k] {
				continue
			}
			if read, ok := geminiFileParts[k]; ok {
				out = append(out, read(k, p[k]))
				continue
			}
			kind, known := geminiPartKinds[k]
			switch {
			case !known:
				out = append(out, admPart{kind: partOther, name: "part:" + typeLabel(k)})
			case kind == partText:
				var s string
				if json.Unmarshal(p[k], &s) != nil {
					out = append(out, admPart{kind: partOther, name: "part:text"})
					continue
				}
				out = append(out, admPart{kind: partText, text: s})
			default:
				out = append(out, admPart{kind: partTool, text: rawJSONText(p[k])})
			}
		}
	}
	return out
}

// --- OpenAI embeddings ---------------------------------------------------------

// decodeEmbeddingsAdmission reads an embeddings input: a string or a list of
// strings is text; token ids (a list of numbers or of lists) are not.
func decodeEmbeddingsAdmission(raw json.RawMessage, acc *accounting) []admMsg {
	if !present(raw) {
		return nil
	}
	var whole string
	if json.Unmarshal(raw, &whole) == nil {
		return []admMsg{{role: roleUser, parts: []admPart{{kind: partText, text: whole}}}}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		parts := make([]admPart, 0, len(many))
		for _, s := range many {
			parts = append(parts, admPart{kind: partText, text: s})
		}
		return []admMsg{{role: roleUser, parts: parts}}
	}
	acc.unaccounted(UnaccountedTokens)
	return nil
}

// --- helpers -------------------------------------------------------------------

// present reports a field that is set to something other than null.
func present(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return t != "" && t != "null"
}

// rawArray decodes a content field that must be a JSON array; a field of any
// other type is unaccounted (the provider may read it in a way this view
// does not).
func rawArray(raw json.RawMessage, field string, acc *accounting) ([]json.RawMessage, bool) {
	if !present(raw) {
		return nil, false
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		acc.unaccounted("field:" + field)
		return nil, false
	}
	return items, true
}

// typeLabel bounds a client-chosen type name used in a label: at most 40
// bytes of [a-z0-9_:.-], anything else replaced, so a label never carries
// request content.
func typeLabel(t string) string {
	if t == "" {
		return "untyped"
	}
	if len(t) > 40 {
		t = t[:40]
	}
	b := []byte(t)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		case c >= 'A' && c <= 'Z':
		default:
			b[i] = '_'
		}
	}
	return string(b)
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
