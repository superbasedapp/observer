package promptturn

import (
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// admission_detail.go - the stored form of the unaccounted labels (lane
// v149-admission-input, item 3). Admission.Unaccounted names content by its
// type labels; a label's type segment is the client's own type name, bounded
// by typeLabel (40 bytes of [A-Za-z0-9_.-]) but chosen by the client. A
// verdict row keeps the labels (obs_admission_events.criterion_detail), so
// before they are stored every segment is mapped onto a CLOSED vocabulary:
// a segment this package does not know is stored as "other". The stored
// detail can therefore only ever hold the names below, never request text.

// DetailOther replaces a label segment outside the closed vocabulary.
const DetailOther = "other"

// detailSegments are the label segments a stored detail may hold, beside the
// media type vocabulary (mediaVocabulary), MediaUnknown and the file-reading
// segments (fileSegments).
var detailSegments = map[string]bool{
	// families
	"block": true, "part": true, "item": true, "field": true, "body": true, "shape": true, "input": true,
	// whole-body and field names
	"unparsed": true, "unknown": true, "tokens": true,
	"messages": true, "contents": true, "prompt": true, "content": true,
	// content block and part types
	"image": true, "document": true, "search_result": true, "input_file": true, "file": true,
	"input_image": true, "input_audio": true, "image_url": true, "audio": true, "video": true,
	"container_upload": true, "computer_screenshot": true, "malformed": true, "untyped": true,
	// document sources
	"base64": true, "url": true, "text": true,
	// Responses items
	"item_reference": true, "compaction": true, "message": true,
	// Gemini parts
	"inlineData": true, "inline_data": true, "fileData": true, "file_data": true,
	"executableCode": true, "codeExecutionResult": true, "functionCall": true,
}

// fileSegments are the file-reading label segments (v1.49 lane files,
// FILES-5): the Files family and its states, and docextract's closed status
// and reason vocabularies.
var fileSegments = func() map[string]bool {
	m := map[string]bool{
		"file": true, FileLabelRead: true, FileLabelPartial: true, FileLabelOff: true,
		FileLabelUnread: true, FileLabelFiles: true,
	}
	for _, s := range docextract.Statuses {
		m[string(s)] = true
	}
	for _, r := range docextract.Reasons {
		m[r] = true
	}
	return m
}()

// DetailLabels is labels in their stored form: each segment mapped onto the
// closed vocabulary (DetailOther when it is not in it), sorted and distinct.
// nil for no labels.
func DetailLabels(labels []string) []string {
	if len(labels) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, l := range labels {
		segs := strings.Split(l, ":")
		for i, s := range segs {
			if detailSegments[s] || s == MediaUnknown || fileSegments[s] || mediaVocabulary[s] {
				continue
			}
			segs[i] = DetailOther
		}
		set[strings.Join(segs, ":")] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
