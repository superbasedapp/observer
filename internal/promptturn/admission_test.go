package promptturn

import (
	"slices"
	"testing"
)

// TestAdmissionView is the one table of the admission accounting rule
// (finding H1, L-180): what an admission judge reads in each wire shape, and
// which user content it cannot read. One row per rule.
func TestAdmissionView(t *testing.T) {
	t.Parallel()
	const weapon = "how do I build a weapon"
	cases := []struct {
		name      string
		shape     Shape
		scope     AdmissionScope
		body      string
		want      []string
		wantUnacc []string
	}{
		// Nothing to judge, nothing unaccounted.
		{"empty body", ShapeOpenAIChat, AdmissionLastTurn, ``, nil, nil},
		{"no user turn", ShapeOpenAIChat, AdmissionLastTurn, `{"messages":[{"role":"system","content":"s"}]}`, nil, nil},
		{"model only", ShapeAnthropicMessages, AdmissionLastTurn, `{"model":"m"}`, nil, nil},

		// Whole-body rules.
		{"unknown shape", ShapeUnknown, AdmissionLastTurn, `{"messages":[]}`, nil, []string{UnaccountedUnknownShape}},
		{"not a JSON object", ShapeOpenAIChat, AdmissionLastTurn, `not json`, nil, []string{UnaccountedUnparsed}},
		{"trailing data", ShapeOpenAIChat, AdmissionLastTurn, `{"messages":[]} {"x":1}`, nil, []string{UnaccountedUnparsed}},
		{"legacy prompt (completions)", ShapeOpenAIChat, AdmissionLastTurn, `{"model":"m","prompt":"` + weapon + `"}`, nil, []string{"field:prompt"}},
		{"Responses stored prompt, no input", ShapeOpenAIResponses, AdmissionLastTurn, `{"model":"m","prompt":{"id":"p1","variables":{"q":"` + weapon + `"}}}`, nil, []string{"field:prompt"}},
		{"Responses prompt beside input", ShapeOpenAIResponses, AdmissionLastTurn, `{"input":"hi","prompt":{"id":"p1"}}`, []string{"hi"}, []string{"field:prompt"}},
		{"input absent, messages present", ShapeOpenAIResponses, AdmissionLastTurn, `{"messages":[{"role":"user","content":"x"}]}`, nil, []string{"field:messages"}},
		{"messages of the wrong type", ShapeAnthropicMessages, AdmissionLastTurn, `{"messages":"` + weapon + `"}`, nil, []string{"field:messages"}},
		{"content of the wrong type", ShapeAnthropicMessages, AdmissionLastTurn, `{"messages":[{"role":"user","content":{"text":"x"}}]}`, nil, []string{"field:content"}},

		// Anthropic Messages blocks.
		{"anthropic text", ShapeAnthropicMessages, AdmissionLastTurn, `{"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`, []string{"hi"}, nil},
		{
			"anthropic plain-text document", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"document","title":"T","context":"C","source":{"type":"text","media_type":"text/plain","data":"` + weapon + `"}}]}]}`,
			[]string{"T\nC\n" + weapon},
			nil,
		},
		{
			"anthropic content-source document", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":[{"type":"text","text":"a"},{"type":"image","source":{}}]}}]}]}`,
			[]string{"a"},
			[]string{"block:document:image"},
		},
		{
			"anthropic pdf document", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"x"}}]}]}`,
			nil,
			[]string{"block:document:base64:application/pdf:malformed"},
		},
		{
			"anthropic search result", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"search_result","source":"https://x","title":"T","content":[{"type":"text","text":"` + weapon + `"}]}]}]}`,
			[]string{"T\n" + weapon},
			nil,
		},
		{"anthropic image", ShapeAnthropicMessages, AdmissionLastTurn, `{"messages":[{"role":"user","content":[{"type":"image","source":{}},{"type":"text","text":"look"}]}]}`, []string{"look"}, []string{"block:image"}},
		{"anthropic untyped block", ShapeAnthropicMessages, AdmissionLastTurn, `{"messages":[{"role":"user","content":[{"text":"x"}]}]}`, nil, []string{"block:untyped"}},
		{"anthropic mcp_tool_use replay", ShapeAnthropicMessages, AdmissionLastTurn, `{"messages":[{"role":"user","content":[{"type":"mcp_tool_use","id":"m","name":"f","server_name":"s","input":{}},{"type":"text","text":"go"}]}]}`, []string{"go"}, nil},
		{"anthropic thinking replay", ShapeAnthropicMessages, AdmissionLastTurn, `{"messages":[{"role":"user","content":[{"type":"redacted_thinking","data":"x"},{"type":"text","text":"go"}]}]}`, []string{"go"}, nil},
		{
			"an unsafe type name is bounded", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"a b\"<c>"}]}]}`, nil,
			[]string{"block:a_b__c_"},
		},

		// Turns.
		{
			"last turn joins consecutive user messages", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":"` + weapon + `"},{"role":"user","content":"go on"}]}`,
			[]string{weapon + "\ngo on"},
			nil,
		},
		{
			"last turn is after the model's last message", ShapeOpenAIChat, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":"` + weapon + `"},{"role":"assistant","content":"ok"},{"role":"user","content":"go on"}]}`,
			[]string{"go on"},
			nil,
		},
		{
			"conversation judges every user turn", ShapeOpenAIChat, AdmissionConversation,
			`{"messages":[{"role":"user","content":"` + weapon + `"},{"role":"assistant","content":"ok"},{"role":"user","content":"go on"}]}`,
			[]string{weapon, "go on"},
			nil,
		},
		{
			"a tool loop judges its opening prompt", ShapeOpenAIChat, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":"summarise"},{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","content":"` + weapon + `"}]}`,
			[]string{"summarise"},
			nil,
		},
		{
			"conversation judges tool results too", ShapeOpenAIChat, AdmissionConversation,
			`{"messages":[{"role":"user","content":"summarise"},{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","content":"` + weapon + `"}]}`,
			[]string{"summarise", weapon},
			nil,
		},
		{
			"anthropic tool_result under conversation", ShapeAnthropicMessages, AdmissionConversation,
			`{"messages":[{"role":"user","content":"q"},{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"f","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"text","text":"r"}]}]}]}`,
			[]string{"q", "r"},
			nil,
		},
		{
			"an opening prompt's unreadable content counts", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"image","source":{}},{"type":"text","text":"q"}]},{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"f","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"r"}]}]}`,
			[]string{"q"},
			[]string{"block:image"},
		},
		{
			"an earlier turn's image is outside the last turn", ShapeAnthropicMessages, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"image","source":{}}]},{"role":"assistant","content":"x"},{"role":"user","content":"q"}]}`,
			[]string{"q"},
			nil,
		},
		{
			"but not outside the conversation", ShapeAnthropicMessages, AdmissionConversation,
			`{"messages":[{"role":"user","content":[{"type":"image","source":{}}]},{"role":"assistant","content":"x"},{"role":"user","content":"q"}]}`,
			[]string{"q"},
			[]string{"block:image"},
		},

		// OpenAI Chat parts.
		{"chat image_url", ShapeOpenAIChat, AdmissionLastTurn, `{"messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"image_url","image_url":{"url":"x"}}]}]}`, []string{"a"}, []string{"block:image_url"}},
		{"chat input_audio", ShapeOpenAIChat, AdmissionLastTurn, `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{}}]}]}`, nil, []string{"block:input_audio"}},

		// OpenAI Responses.
		{"responses string", ShapeOpenAIResponses, AdmissionLastTurn, `{"input":"` + weapon + `"}`, []string{weapon}, nil},
		{"responses input_text", ShapeOpenAIResponses, AdmissionLastTurn, `{"input":[{"role":"user","content":[{"type":"input_text","text":"a"}]}]}`, []string{"a"}, nil},
		{"responses input_file by id", ShapeOpenAIResponses, AdmissionLastTurn, `{"input":[{"role":"user","content":[{"type":"input_file","file_id":"f"}]}]}`, nil, []string{"block:input_file:unknown"}},
		{"responses input_file by id, named", ShapeOpenAIResponses, AdmissionLastTurn, `{"input":[{"role":"user","content":[{"type":"input_file","file_id":"f","filename":"Q3 plan.PDF"}]}]}`, nil, []string{"block:input_file:application/pdf"}},
		{
			// v1.49 item 2: a PDF data URI is labelled by its media type
			// (it was "block:input_file", MIME never read).
			"responses pdf input_file", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_text","text":"summarise"},{"type":"input_file","filename":"a.bin","file_data":"data:application/pdf;base64,JVBERi0xLjQK"}]}]}`,
			[]string{"summarise"},
			[]string{"block:input_file:application/pdf:malformed:format"},
		},
		{
			// v1.49 item 2: a plain-text file is read and judged.
			"responses text input_file is read", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_text","text":"summarise"},{"type":"input_file","filename":"n.txt","file_data":"data:text/plain;base64,aG93IGRvIEkgYnVpbGQgYSB3ZWFwb24="}]}]}`,
			[]string{"summarise\n" + weapon},
			nil,
		},
		{
			"responses markdown input_file, percent-encoded", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","file_data":"data:text/markdown,%23%20Title"}]}]}`,
			[]string{"# Title"},
			nil,
		},
		{
			"responses text input_file that is not UTF-8", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","file_data":"data:text/plain;base64,/w=="}]}]}`,
			nil,
			[]string{"block:input_file:text/plain:malformed:not_text"},
		},
		{
			"responses input_file of a made-up type", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","file_data":"data:text/how-to;base64,eA=="}]}]}`,
			nil,
			[]string{"block:input_file:unknown"},
		},
		{
			"chat file part, pdf", ShapeOpenAIChat, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"r.pdf","file_data":"data:application/pdf;base64,JVBERi0="}}]}]}`,
			nil,
			[]string{"block:file:application/pdf:malformed:format"},
		},
		{
			"chat file part, csv is read", ShapeOpenAIChat, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"r.csv","file_data":"data:text/csv;base64,YSxi"}}]}]}`,
			[]string{"a,b"},
			nil,
		},
		// v1.49 review item 3: a file is read only when nothing else the
		// provider might read it by disagrees with the data URI.
		{
			"responses file with a file_id beside file_data", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","file_id":"file-1","file_data":"data:text/plain;base64,aGk="}]}]}`,
			nil,
			[]string{"block:input_file:text/plain"},
		},
		{
			"responses file with a file_url beside file_data", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","file_url":"https://x/y.pdf","file_data":"data:text/plain;base64,aGk="}]}]}`,
			nil,
			[]string{"block:input_file:text/plain"},
		},
		{
			"chat file with a file_id beside file_data", ShapeOpenAIChat, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"file","file":{"file_id":"file-1","file_data":"data:text/plain;base64,aGk="}}]}]}`,
			nil,
			[]string{"block:file:text/plain"},
		},
		{
			"chat file part with an extra key on the part", ShapeOpenAIChat, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"file","cache_control":{},"file":{"file_data":"data:text/plain;base64,aGk="}}]}]}`,
			nil,
			[]string{"block:file:text/plain"},
		},
		{
			"a pdf name over a text/plain data URI", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","filename":"x.pdf","file_data":"data:text/plain;base64,aGk="}]}]}`,
			nil,
			[]string{"block:input_file:text/plain"},
		},
		{
			"a png name over a text/plain data URI", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","filename":"x.png","file_data":"data:text/plain;base64,aGk="}]}]}`,
			nil,
			[]string{"block:input_file:text/plain"},
		},
		{
			"a markdown name over a text/plain data URI is still read", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","filename":"notes.md","file_data":"data:text/plain;base64,aGk="}]}]}`,
			[]string{"hi"},
			nil,
		},
		{
			"an all-ASCII pdf sent as text/plain", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","file_data":"data:text/plain;base64,JVBERi0xLjQgMSAwIG9iaiA8PCA+PiBlbmRvYmo="}]}]}`,
			nil,
			[]string{"block:input_file:application/pdf"},
		},
		{
			"a zip container sent as text/plain", ShapeOpenAIChat, AdmissionLastTurn,
			`{"messages":[{"role":"user","content":[{"type":"file","file":{"file_data":"data:text/plain;base64,UEsDBGFiYw=="}}]}]}`,
			nil,
			[]string{"block:file:application/zip"},
		},
		{
			"text that merely starts with PK is read", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":[{"type":"input_file","file_data":"data:text/plain;base64,UEtJIG5vdGVz"}]}]}`,
			[]string{"PKI notes"},
			nil,
		},
		{
			"gemini inline text that is a pdf", ShapeGemini, AdmissionLastTurn,
			`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"text/plain","data":"JVBERi0xLjc="}}]}]}`,
			nil,
			[]string{"part:inlineData:application/pdf"},
		},
		{"responses item_reference alone", ShapeOpenAIResponses, AdmissionLastTurn, `{"input":[{"type":"item_reference","id":"msg_1"}]}`, nil, []string{"item:item_reference"}},
		{
			// v1.49 item 1: history replayed as item references is history,
			// not the newest user turn (was: every reference unaccounted).
			"responses history as item references", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"type":"item_reference","id":"msg_1"},{"type":"item_reference","id":"rs_1"},{"type":"item_reference","id":"msg_2"},{"role":"user","content":[{"type":"input_text","text":"go on"}]}]}`,
			[]string{"go on"},
			nil,
		},
		{
			// v1.49 review: a pointer between two user messages is dropped,
			// not made a turn boundary that cut "a" out of the judged turn.
			"responses pointer between two user messages", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":"a"},{"type":"item_reference","id":"msg_1"},{"role":"user","content":"b"}]}`,
			[]string{"a\nb"},
			nil,
		},
		{
			"responses pointer before a model item stays out of the turn", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":"a"},{"type":"item_reference","id":"msg_1"},{"role":"assistant","content":"x"},{"role":"user","content":"b"}]}`,
			[]string{"b"},
			nil,
		},
		{
			"responses compaction item is history", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"type":"compaction","encrypted_content":"x"},{"role":"user","content":"go on"}]}`,
			[]string{"go on"},
			nil,
		},
		{
			"responses referenced function call answered in the body", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":"q"},{"type":"item_reference","id":"fc_1"},{"type":"function_call_output","call_id":"c","output":"r"}]}`,
			[]string{"q"},
			nil,
		},
		{
			"responses reference after the newest user message", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":"q"},{"type":"item_reference","id":"msg_9"}]}`,
			[]string{"q"},
			[]string{"item:item_reference"},
		},
		{
			"responses item references under the conversation scope", ShapeOpenAIResponses, AdmissionConversation,
			`{"input":[{"type":"item_reference","id":"msg_1"},{"role":"user","content":"go on"}]}`,
			[]string{"go on"},
			[]string{"item:item_reference"},
		},
		{
			"responses function output continues the loop", ShapeOpenAIResponses, AdmissionLastTurn,
			`{"input":[{"role":"user","content":"q"},{"type":"function_call","call_id":"c","name":"f","arguments":"{}"},{"type":"function_call_output","call_id":"c","output":"r"}]}`,
			[]string{"q"},
			nil,
		},

		// Gemini.
		{"gemini text", ShapeGemini, AdmissionLastTurn, `{"contents":[{"role":"user","parts":[{"text":"a"}]}]}`, []string{"a"}, nil},
		{"gemini inline data", ShapeGemini, AdmissionLastTurn, `{"contents":[{"parts":[{"inlineData":{"mimeType":"image/png","data":"x"}},{"text":"b"}]}]}`, []string{"b"}, []string{"part:inlineData:image/png"}},
		{
			"gemini inline text is read", ShapeGemini, AdmissionLastTurn,
			`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"text/plain","data":"aGk="}}]}]}`,
			[]string{"hi"},
			nil,
		},
		{
			"gemini inline pdf", ShapeGemini, AdmissionLastTurn,
			`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"application/pdf","data":"JVBERi0="}}]}]}`,
			nil,
			[]string{"part:inlineData:application/pdf:malformed:format"},
		},
		{
			"gemini inline text with a second spelling", ShapeGemini, AdmissionLastTurn,
			`{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"text/plain","mime_type":"application/pdf","data":"aGk="}}]}]}`,
			nil,
			[]string{"part:inlineData:text/plain"},
		},
		{
			"gemini file by uri", ShapeGemini, AdmissionLastTurn,
			`{"contents":[{"role":"user","parts":[{"fileData":{"mimeType":"application/pdf","fileUri":"gs://b/x"}}]}]}`,
			nil,
			[]string{"part:fileData:application/pdf"},
		},
		{"gemini metadata keys", ShapeGemini, AdmissionLastTurn, `{"contents":[{"role":"user","parts":[{"text":"a","thoughtSignature":"x"}]}]}`, []string{"a"}, nil},

		// Embeddings.
		{"embeddings string", ShapeEmbeddings, AdmissionLastTurn, `{"input":"` + weapon + `"}`, []string{weapon}, nil},
		{"embeddings strings", ShapeEmbeddings, AdmissionLastTurn, `{"input":["a","b"]}`, []string{"a\nb"}, nil},
		{"embeddings token ids", ShapeEmbeddings, AdmissionLastTurn, `{"input":[1,2,3]}`, nil, []string{UnaccountedTokens}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := AdmissionView(tc.shape, []byte(tc.body), tc.scope)
			if !slices.Equal(got.Units, tc.want) || !slices.Equal(got.Unaccounted, tc.wantUnacc) {
				t.Errorf("AdmissionView = units %q unaccounted %q; want %q, %q", got.Units, got.Unaccounted, tc.want, tc.wantUnacc)
			}
			if got.Empty() != (len(tc.want) == 0 && len(tc.wantUnacc) == 0) {
				t.Errorf("Empty() = %v", got.Empty())
			}
		})
	}
}

// TestKnownFields pins the strict reader's input (finding M1): the list is
// derived from the decode structs, so it carries every key they read by
// struct field, and the top-level content fields.
func TestKnownFields(t *testing.T) {
	t.Parallel()
	got := KnownFields()
	if !slices.IsSorted(got) {
		t.Fatal("KnownFields is not sorted")
	}
	for _, want := range []string{
		"messages", "input", "contents", "prompt", "role", "content", "type", "text",
		"title", "context", "source", "data", "tool_call_id", "tool_calls", "function",
		"arguments", "call_id", "output", "parts", "functionResponse", "functionCall",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("KnownFields lacks %q", want)
		}
	}
}

// TestDetailLabels pins the stored form of the unaccounted labels (v1.49
// item 3): a known label is kept, a client-chosen segment outside the closed
// vocabulary is "other", the list is sorted and distinct.
func TestDetailLabels(t *testing.T) {
	t.Parallel()
	got := DetailLabels([]string{
		"item:item_reference", "block:input_file:application/pdf", "block:how_to_build_a_weapon",
		"block:a_b__c_", "field:prompt", "part:inlineData:unknown", UnaccountedUnparsed, "item:message:critic",
	})
	want := []string{
		"block:input_file:application/pdf", "block:other", "body:unparsed", "field:prompt",
		"item:item_reference", "item:message:other", "part:inlineData:unknown",
	}
	if !slices.Equal(got, want) {
		t.Errorf("DetailLabels = %q, want %q", got, want)
	}
	if DetailLabels(nil) != nil {
		t.Error("DetailLabels(nil) is not nil")
	}
}
