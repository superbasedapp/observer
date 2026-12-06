package promptturn

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// admission_files.go - the ONE seam between the admission view and the
// files a request body carries inline (lane v149-admission-input item 2;
// v1.49 round 2 lane files, operator ruling RU-5): what kind of file each
// one is (from its data URI, its file name's extension and its own leading
// bytes), whether the view reads it, and, when it does, its text through
// internal/docextract (PDF, DOCX, XLSX, PPTX, ODT/ODS/ODP, RTF, HTML, EPUB
// and the plain-text kinds).
//
// The rule, an ordered table (resolveFile):
//
//  1. a part with a key the view does not read (a file_id or file_url beside
//     the data), or a file sent by id or URL only, is unaccounted: the
//     provider may read the file from somewhere the view cannot;
//  2. a file whose name's extension names another type than its data URI
//     is unaccounted (two text types agree);
//  3. a file larger than docextract's input bound is unaccounted
//     ("too_large");
//  4. the first KiB of the decoded bytes is sniffed (FILES-4, a PDF may lead
//     with junk, a zip may be prepended with text). A signature that is not
//     compatible with the declared type (a PDF sent as text/plain) is
//     unaccounted under the signature's type: the provider may read the
//     bytes either way;
//  5. an image, audio or video, a type outside the vocabulary, and, when the
//     org turned document reading off (ViewOptions.Files), every type that
//     is not a plain-text kind, are unaccounted;
//  6. anything else is read. A full read joins the turn's text and labels
//     the file "file:read:<media>"; a read stopped at a bound, or that left
//     part of the file unrendered (image-only PDF pages, glyphs with no
//     Unicode mapping, an embedded chunk), joins what was read AND stays
//     unaccounted ("<family>:<media>:partial:<reason>"), so the org's
//     unaccounted setting decides; a file that is malformed, encrypted or
//     unsupported is unaccounted with its status.
//
// Files are read lazily: only the files in the turns the scope judges are
// decoded and parsed, under one request budget (MaxRequestFileChars,
// MaxRequestFileTime, MaxRequestFiles) on top of docextract's per-file
// bounds. Labels are content-free and closed (DetailLabels).

// Request-wide bounds on reading files (docextract bounds each file).
const (
	// MaxRequestFileChars bounds the text read from all files of one
	// request, in bytes: 192 KiB, under what the admission judge reads by
	// default (64 windows of 3500 bytes, 200 overlapping). Text past it
	// would make the verdict a judge error; instead the file is read
	// partially ("partial:chars") and the rest is unaccounted.
	MaxRequestFileChars = 192 << 10
	// MaxRequestFileTime bounds the wall time spent reading files for one
	// request.
	MaxRequestFileTime = 5 * time.Second
	// MaxRequestFiles bounds the files read for one request.
	MaxRequestFiles = 32
)

// FileReading is whether the view reads documents (operator ruling RU-5:
// on by default; an org setting turns it off).
type FileReading int

// The file-reading settings.
const (
	// FilesRead reads every supported file (the default).
	FilesRead FileReading = iota
	// FilesTextOnly reads the plain-text kinds only (text, Markdown, CSV,
	// TSV, JSON, XML, YAML, source code): documents (PDF, office, RTF,
	// HTML, EPUB) are unaccounted with the suffix "off", as before RU-5.
	FilesTextOnly
)

// ViewOptions are the admission view's settings. The zero value is the
// default (every supported file read).
type ViewOptions struct {
	Files FileReading
	// Cache remembers extractions by content digest (nil: none); the node
	// proxy and the gateway gate each keep one for the process (S6).
	Cache *FileCache
	// CachePartition is the tenant (the org id on a shared gateway; empty
	// on a node): it keeps one tenant's cached files apart from another's
	// and caps the read slots one tenant holds at once (r4 S-d).
	CachePartition string
	// limiter hands out the read slots (nil: the process's); tests inject
	// one.
	limiter *FileReadLimiter
	// now is the clock (nil: time.Now); tests inject one.
	now func() time.Time
}

// MediaUnknown is the media type label of a file whose type is not stated,
// or not one of the closed vocabulary's.
const MediaUnknown = "unknown"

// Label segments a file label may carry after its media type.
const (
	// FileLabelRead / FileLabelPartial are the Files families' second
	// segment ("file:read:<media>", "file:partial:<media>:<reason>").
	FileLabelRead    = "read"
	FileLabelPartial = "partial"
	// FileLabelOff: the org turned document reading off.
	FileLabelOff = "off"
	// FileLabelUnread: the request's file budget was spent before this file.
	FileLabelUnread = "unread"
	// FileLabelFiles: the reason when MaxRequestFiles was reached.
	FileLabelFiles = "files"
)

// mediaVocabulary is the closed media type vocabulary: every type
// docextract reads, plus the types the view only labels.
var mediaVocabulary = func() map[string]bool {
	m := map[string]bool{
		"application/octet-stream":  true,
		"application/x-ole-storage": true,
		"image/png":                 true,
		"image/jpeg":                true,
		"image/gif":                 true,
		"image/webp":                true,
		"image/heic":                true,
		"audio/mpeg":                true,
		"audio/wav":                 true,
		"audio/ogg":                 true,
		"video/mp4":                 true,
	}
	for _, t := range docextract.MediaTypes() {
		m[t] = true
	}
	return m
}()

// mediaAliases maps a non-canonical spelling onto its vocabulary entry.
var mediaAliases = map[string]string{
	"text/x-markdown":        "text/markdown",
	"text/json":              "application/json",
	"application/x-yaml":     "application/yaml",
	"text/yaml":              "application/yaml",
	"text/x-yaml":            "application/yaml",
	"text/rtf":               "application/rtf",
	"application/xhtml+xml":  "text/html",
	"text/javascript":        "text/x-code",
	"application/javascript": "text/x-code",
	"application/typescript": "text/x-code",
	"text/x-python":          "text/x-code",
	"text/x-script.python":   "text/x-code",
	"text/x-go":              "text/x-code",
	"text/x-java":            "text/x-code",
	"text/x-java-source":     "text/x-code",
	"text/x-c":               "text/x-code",
	"text/x-c++":             "text/x-code",
	"text/x-csharp":          "text/x-code",
	"text/x-ruby":            "text/x-code",
	"text/x-php":             "text/x-code",
	"text/x-rust":            "text/x-code",
	"text/x-sh":              "text/x-code",
	"application/x-sh":       "text/x-code",
	"text/x-shellscript":     "text/x-code",
	"application/sql":        "text/x-code",
	"text/x-sql":             "text/x-code",
	"text/css":               "text/x-code",
	"text/x-tex":             "text/x-code",
	"image/jpg":              "image/jpeg",
	"audio/x-wav":            "audio/wav",
	"audio/mp3":              "audio/mpeg",
}

// extensionMedia maps a file name extension onto its media type, for a file
// whose data does not name one.
var extensionMedia = map[string]string{
	".txt": "text/plain", ".text": "text/plain", ".log": "text/plain", ".md": "text/markdown", ".markdown": "text/markdown",
	".csv": "text/csv", ".tsv": "text/tab-separated-values", ".json": "application/json", ".jsonl": "application/json",
	".xml": "application/xml", ".yaml": "application/yaml", ".yml": "application/yaml",
	".pdf": "application/pdf", ".html": "text/html", ".htm": "text/html", ".xhtml": "text/html",
	".rtf": "application/rtf", ".epub": "application/epub+zip",
	".doc": "application/msword", ".xls": "application/vnd.ms-excel", ".ppt": "application/vnd.ms-powerpoint",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".odt":  "application/vnd.oasis.opendocument.text",
	".ods":  "application/vnd.oasis.opendocument.spreadsheet",
	".odp":  "application/vnd.oasis.opendocument.presentation",
	".zip":  "application/zip",
	".png":  "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
	".heic": "image/heic", ".mp3": "audio/mpeg", ".wav": "audio/wav", ".ogg": "audio/ogg", ".mp4": "video/mp4",
}

// codeExtensions are source-code file extensions (text/x-code).
var codeExtensions = []string{
	".go", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".kts", ".scala", ".c", ".h",
	".cc", ".cpp", ".cxx", ".hpp", ".cs", ".rb", ".php", ".rs", ".swift", ".m", ".sh", ".bash", ".zsh",
	".ps1", ".sql", ".css", ".scss", ".less", ".lua", ".pl", ".r", ".dart", ".vue", ".svelte", ".toml",
	".ini", ".cfg", ".conf", ".tex", ".proto", ".graphql", ".tf", ".hcl", ".gradle", ".ex", ".exs", ".erl",
	".hs", ".clj", ".fs", ".vb", ".bat", ".cmake", ".mk", ".dockerfile", ".ipynb",
}

// compoundExtensions are the multi-dot endings path.Ext cannot see (it
// gives ".example" for ".env.example"; r3 files nit 4), matched as a
// suffix of the lower-cased name before the one-dot table.
var compoundExtensions = map[string]string{
	".env.example": "text/x-code",
}

func init() {
	for _, e := range codeExtensions {
		extensionMedia[e] = "text/x-code"
	}
}

// closedMedia maps a client-stated media type onto the closed vocabulary:
// lower-cased, parameters dropped, an alias resolved; anything else is
// MediaUnknown.
func closedMedia(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	if i := strings.IndexByte(m, ';'); i >= 0 {
		m = strings.TrimSpace(m[:i])
	}
	if a, ok := mediaAliases[m]; ok {
		m = a
	}
	if mediaVocabulary[m] {
		return m
	}
	return MediaUnknown
}

// extMedia is the media type a file name's extension implies (MediaUnknown
// when none). The name itself is never kept.
func extMedia(name string) string {
	if name == "" {
		return MediaUnknown
	}
	lower := strings.ToLower(path.Base(name))
	for suffix, m := range compoundExtensions {
		if strings.HasSuffix(lower, suffix) {
			return m
		}
	}
	if m, ok := extensionMedia[path.Ext(lower)]; ok {
		return m
	}
	return MediaUnknown
}

// isText reports a plain-text kind (read even with document reading off).
func isText(media string) bool { return docextract.FormatForMedia(media) == docextract.FormatText }

// readableMedia reports a media type docextract reads (or reports on: an
// OLE file is read to tell legacy Office from an encrypted package).
func readableMedia(media string) bool {
	f := docextract.FormatForMedia(media)
	return docextract.Readable(f) || f == docextract.FormatOLE
}

// noClaim reports a media type that names no format: none stated, or the
// generic binary type.
func noClaim(media string) bool { return media == MediaUnknown || media == "application/octet-stream" }

// mediaAgrees reports whether a file name's extension agrees with its
// declared media type: no claim on either side, the same type, or two types
// the view reads as plain text (a .md file sent as text/plain is still text
// to the provider). A known extension naming any other type disagrees: the
// provider may read the file by its name.
func mediaAgrees(declared, fromExt string) bool {
	return noClaim(fromExt) || noClaim(declared) || fromExt == declared || (isText(fromExt) && isText(declared))
}

// fileRef is one inline file, as the decoders found it: decided (decode,
// sniff, read) only when its turn is judged (fileReader.resolve).
type fileRef struct {
	family   string // "block:input_file", "block:file", "part:inlineData", "block:document:base64"
	declared string // the data's stated media type (closed), MediaUnknown when none
	fromExt  string // the file name extension's media type, MediaUnknown when none
	// extra: the part carries a key beyond the ones the view reads (a
	// file_id or file_url beside file_data, a twin spelling): the provider
	// may read the file from that key instead (v1.49 review, item 3).
	extra bool
	// inline is false for a file sent by id or URL (no bytes to read).
	inline   bool
	payload  string // the encoded data
	isBase64 bool
}

// labelMedia is the media type a label names for f before its bytes are
// read: the declared type, else the extension's.
func (f *fileRef) labelMedia() string {
	if f.declared != MediaUnknown {
		return f.declared
	}
	return f.fromExt
}

// fileFields are the fields of an inline file part, read by exact key (no
// case folding, so the view reads exactly the key a case-sensitive provider
// reads).
type fileFields struct {
	data     string // file_data: a data URI (OpenAI)
	filename string
	extra    bool
}

// fileFieldsOf reads file_data and filename from a file part object; a field
// of the wrong JSON type reads as absent. allowed are the keys beside
// file_data and filename the object may carry (a Responses part's "type");
// any other key sets extra.
func fileFieldsOf(raw json.RawMessage, allowed ...string) fileFields {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return fileFields{}
	}
	var f fileFields
	_ = json.Unmarshal(obj["file_data"], &f.data)
	_ = json.Unmarshal(obj["filename"], &f.filename)
	f.extra = hasKeyBeyond(obj, append([]string{"file_data", "filename"}, allowed...)...)
	return f
}

// hasKeyBeyond reports whether obj has a key not in keys.
func hasKeyBeyond(obj map[string]json.RawMessage, keys ...string) bool {
	for k := range obj {
		known := false
		for _, a := range keys {
			if k == a {
				known = true
				break
			}
		}
		if !known {
			return true
		}
	}
	return false
}

// filePart is one OpenAI inline file as a lazy admission part.
func filePart(family string, f fileFields) admPart {
	ref := &fileRef{family: family, declared: MediaUnknown, fromExt: extMedia(f.filename), extra: f.extra}
	if s := f.data; len(s) >= 5 && strings.EqualFold(s[:5], "data:") {
		head, payload, found := strings.Cut(s[5:], ",")
		params := strings.Split(head, ";")
		ref.declared = closedMedia(params[0])
		for _, p := range params[1:] {
			if strings.EqualFold(strings.TrimSpace(p), "base64") {
				ref.isBase64 = true
			}
		}
		ref.inline, ref.payload = found, payload
	}
	return admPart{kind: partFile, file: ref}
}

// geminiBlobPart reads a Gemini inlineData part ({"mimeType", "data"}: raw
// base64), a file like any other under "part:inlineData"; a blob with any
// other key is unaccounted.
func geminiBlobPart(key string, raw json.RawMessage) admPart {
	label := "part:" + typeLabel(key)
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return admPart{kind: partOther, name: label}
	}
	var mime, data string
	_ = json.Unmarshal(obj["mimeType"], &mime)
	ref := &fileRef{family: label, declared: closedMedia(mime), fromExt: MediaUnknown, isBase64: true}
	for k := range obj {
		if k != "mimeType" && k != "data" {
			// A key the view does not read (a snake_case twin, a display
			// name): the provider may read the blob differently.
			ref.extra = true
		}
	}
	if json.Unmarshal(obj["data"], &data) == nil {
		ref.inline, ref.payload = true, data
	}
	return admPart{kind: partFile, file: ref}
}

// geminiFileDataPart labels a Gemini fileData part (a file by URI) by its
// stated media type; the view never fetches it.
func geminiFileDataPart(key string, raw json.RawMessage) admPart {
	var obj map[string]json.RawMessage
	var mime string
	if json.Unmarshal(raw, &obj) == nil {
		_ = json.Unmarshal(obj["mimeType"], &mime)
	}
	return admPart{kind: partOther, name: "part:" + typeLabel(key) + ":" + closedMedia(mime)}
}

// anthropicBase64Document is an Anthropic document block's base64 source
// (its media_type and data), a file like any other under
// "block:document:base64".
func anthropicBase64Document(mediaType string, data json.RawMessage) admPart {
	ref := &fileRef{family: "block:document:base64", declared: closedMedia(mediaType), fromExt: MediaUnknown, isBase64: true}
	var s string
	if json.Unmarshal(data, &s) == nil {
		ref.inline, ref.payload = true, s
	}
	return admPart{kind: partFile, file: ref}
}

// imageMagic labels an image by its signature (docextract only says
// "image").
var imageMagic = []struct{ prefix, media string }{
	{"\x89PNG", "image/png"}, {"\xFF\xD8\xFF", "image/jpeg"}, {"GIF8", "image/gif"}, {"RIFF", "image/webp"},
}

// sniffedMedia is the media type a signature names, for a label.
func sniffedMedia(format docextract.Format, data []byte) string {
	switch format {
	case docextract.FormatPDF:
		return "application/pdf"
	case docextract.FormatZip:
		return "application/zip"
	case docextract.FormatRTF:
		return "application/rtf"
	case docextract.FormatOLE:
		return "application/x-ole-storage"
	case docextract.FormatImage:
		for _, m := range imageMagic {
			if strings.HasPrefix(string(data[:min(len(data), 8)]), m.prefix) {
				return m.media
			}
		}
	}
	return MediaUnknown
}

// formatMedia is the media type docextract classified a zip as, for the
// read label of a file whose declared type named no format.
var formatMedia = map[docextract.Format]string{
	docextract.FormatDOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	docextract.FormatXLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	docextract.FormatPPTX: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	docextract.FormatODT:  "application/vnd.oasis.opendocument.text",
	docextract.FormatODS:  "application/vnd.oasis.opendocument.spreadsheet",
	docextract.FormatODP:  "application/vnd.oasis.opendocument.presentation",
	docextract.FormatEPUB: "application/epub+zip",
	docextract.FormatPDF:  "application/pdf",
	docextract.FormatRTF:  "application/rtf",
	docextract.FormatOLE:  "application/x-ole-storage",
}

// fileReader reads the files of one request under its budget; one per
// AdmissionView call.
type fileReader struct {
	opts     ViewOptions
	deadline time.Time
	chars    int
	files    int
	read     map[string]bool        // Files labels
	cache    map[*fileRef][]admPart // a file resolved twice (the tool-loop fallback) is read once
}

func newFileReader(opts ViewOptions) *fileReader {
	if opts.now == nil {
		opts.now = time.Now
	}
	return &fileReader{opts: opts, read: map[string]bool{}, cache: map[*fileRef][]admPart{}}
}

// labels is the sorted Files labels.
func (r *fileReader) labels() []string {
	if len(r.read) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.read))
	for k := range r.read {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// resolve is the admission parts of one file: its text (partText), and an
// unaccounted label (partOther) when anything of it was not read.
func (r *fileReader) resolve(f *fileRef) []admPart {
	if p, ok := r.cache[f]; ok {
		return p
	}
	p := r.decide(f)
	r.cache[f] = p
	return p
}

// unacc is one unaccounted file label.
func unacc(family, media string, suffix ...string) []admPart {
	name := family + ":" + media
	for _, s := range suffix {
		if s != "" {
			name += ":" + s
		}
	}
	return []admPart{{kind: partOther, name: name}}
}

// decide is the rule table of the file comment, top-down.
func (r *fileReader) decide(f *fileRef) []admPart {
	label := f.labelMedia()
	if f.extra || !f.inline {
		return unacc(f.family, label)
	}
	if !mediaAgrees(f.declared, f.fromExt) {
		return unacc(f.family, label)
	}
	claim := f.declared
	if noClaim(claim) {
		claim = f.fromExt
	}
	if !noClaim(claim) && !readableMedia(claim) {
		// An image, audio or video: never decoded (the check reads text).
		return unacc(f.family, claim)
	}
	// The request's file budget is checked before the payload is decoded
	// (r3 files nit 1: a file past the budget is never decoded), and again
	// below with the time the slot wait and the decode took.
	if why := r.spent(); why != "" {
		return unacc(f.family, label, FileLabelUnread, why)
	}
	// The cache is consulted before a slot is taken (r4 S-e): a file this
	// tenant's requests already read is answered from its payload digest,
	// never decoded again and never waiting behind another file's read.
	key, keyed := r.cacheKey(f, claim, r.maxChars())
	if keyed {
		if ent, ok := r.opts.Cache.get(key); ok {
			return r.settle(f, ent.format, ent.claim, ent.res)
		}
	}
	// One of the process's read slots is held from the decode to the end of
	// the read (S7), at most the limiter's per-tenant share of them for this
	// tenant (r4 S-d): a file waits for one at most until the request's file time
	// runs out, and is then unaccounted, never read past the budget.
	limiter, tenant := r.opts.limiter, r.opts.CachePartition
	if limiter == nil {
		limiter = defaultFileReadLimiter.Load()
	}
	if !limiter.acquire(tenant, r.opts.now(), r.fileDeadline()) {
		return unacc(f.family, label, FileLabelUnread, docextract.ReasonTime)
	}
	defer limiter.release(tenant)
	data, status := decodePayload(f.payload, f.isBase64)
	if status != "" {
		return unacc(f.family, label, status, reasonFor(status))
	}
	format := docextract.FormatForMedia(claim)
	sniffed := docextract.SniffFor(data, format)
	switch {
	case sniffed == docextract.FormatUnknown:
	case noClaim(claim):
		format, claim = sniffed, sniffedMedia(sniffed, data)
	case docextract.Compatible(format, sniffed):
		if sniffed == docextract.FormatOLE {
			format = docextract.FormatOLE
		}
	default:
		// The bytes are another format than the declared type: the provider
		// may read them either way (v1.49 review, admission item 3).
		return unacc(f.family, sniffedMedia(sniffed, data))
	}
	if noClaim(claim) || !docextract.Readable(format) && format != docextract.FormatOLE {
		return unacc(f.family, claim)
	}
	if r.opts.Files == FilesTextOnly && format != docextract.FormatText {
		return unacc(f.family, claim, FileLabelOff)
	}
	lim, why := r.limits()
	if why != "" {
		return unacc(f.family, claim, FileLabelUnread, why)
	}
	extract := extractFile
	if r.opts.Files == FilesTextOnly {
		// Only plain text is read here: a bounded, metered text decode
		// (docextract's extractText) that needs no child process.
		extract = inProcessExtractor
	}
	res, unread := extract(docextract.Input{Data: data, Format: format}, lim)
	if unread != "" {
		// The read did not run to an outcome (an out-of-process read
		// killed or crashed): unread, never cached, never charged as read.
		return unacc(f.family, claim, FileLabelUnread, unread)
	}
	if keyed {
		r.opts.Cache.put(fileCacheEntry{key: key, format: format, claim: claim, res: res})
	}
	return r.settle(f, format, claim, res)
}

// settle is the admission parts of a file read as format (claimed as
// claim), with res its extraction, read now or remembered by the cache: the
// request's file count and characters are charged either way.
func (r *fileReader) settle(f *fileRef, format docextract.Format, claim string, res docextract.Result) []admPart {
	if noClaim(claim) || !docextract.Readable(format) && format != docextract.FormatOLE {
		return unacc(f.family, claim)
	}
	if r.opts.Files == FilesTextOnly && format != docextract.FormatText {
		return unacc(f.family, claim, FileLabelOff)
	}
	r.files++
	r.chars += len(res.Text)
	if media, ok := formatMedia[res.Format]; ok && (format == docextract.FormatZip || noClaim(f.declared) && noClaim(f.fromExt)) {
		claim = media
	}
	var text []admPart
	if t := strings.TrimSpace(res.Text); t != "" {
		text = []admPart{{kind: partText, text: t, fromFile: true}}
	}
	switch res.Status {
	case docextract.StatusRead:
		r.read["file:"+FileLabelRead+":"+claim] = true
		return text
	case docextract.StatusPartial:
		r.read["file:"+FileLabelPartial+":"+claim+":"+res.Reason] = true
		return append(text, unacc(f.family, claim, FileLabelPartial, res.Reason)...)
	}
	return unacc(f.family, claim, string(res.Status), res.Reason)
}

// limits is the next file's docextract bounds under the request budget,
// or why the budget is spent.
func (r *fileReader) limits() (docextract.Limits, string) {
	if why := r.spent(); why != "" {
		return docextract.Limits{}, why
	}
	now := r.opts.now()
	lim := docextract.DefaultLimits()
	lim.Now = r.opts.now
	lim.Deadline = now.Add(docextract.DefaultFileTime)
	if r.deadline.Before(lim.Deadline) {
		lim.Deadline = r.deadline
	}
	lim.MaxChars = r.maxChars()
	return lim, ""
}

// maxChars is the next file's character bound under the request budget.
func (r *fileReader) maxChars() int {
	return min(docextract.DefaultLimits().MaxChars, MaxRequestFileChars-r.chars)
}

// spent is why the request's file budget is spent ("" while it is not):
// the file count, the file time or the file characters.
func (r *fileReader) spent() string {
	deadline := r.fileDeadline()
	switch {
	case r.files >= MaxRequestFiles:
		return FileLabelFiles
	case !r.opts.now().Before(deadline):
		return docextract.ReasonTime
	case r.chars >= MaxRequestFileChars:
		return docextract.ReasonChars
	}
	return ""
}

// fileDeadline is the request's file-time deadline, set on first use.
func (r *fileReader) fileDeadline() time.Time {
	if r.deadline.IsZero() {
		r.deadline = r.opts.now().Add(MaxRequestFileTime)
	}
	return r.deadline
}

// Payload decode outcomes (label suffixes).
const (
	payloadTooLarge  = string(docextract.StatusTooLarge)
	payloadMalformed = string(docextract.StatusMalformed)
)

// reasonFor is the reason segment beside a payload outcome.
func reasonFor(status string) string {
	if status == payloadTooLarge {
		return docextract.ReasonInput
	}
	return ""
}

// decodePayload decodes a file's data (base64 or percent-encoded) within
// docextract's input bound; status is "" on success, else a label suffix.
func decodePayload(payload string, isBase64 bool) ([]byte, string) {
	limit := docextract.DefaultMaxInputBytes
	if payloadOversize(payload, isBase64) {
		return nil, payloadTooLarge
	}
	if isBase64 {
		payload = strings.TrimRight(payload, "\r\n")
		b, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return nil, payloadMalformed
		}
		return b, ""
	}
	t, err := url.PathUnescape(payload)
	if err != nil {
		return nil, payloadMalformed
	}
	if len(t) > limit {
		return nil, payloadTooLarge
	}
	return []byte(t), ""
}

// payloadOversize reports a payload that decodes past docextract's input
// bound by its length alone (it is refused without being decoded).
func payloadOversize(payload string, isBase64 bool) bool {
	limit := docextract.DefaultMaxInputBytes
	if isBase64 {
		return base64.StdEncoding.DecodedLen(len(strings.TrimRight(payload, "\r\n"))) > limit+3
	}
	return len(payload) > 3*limit
}

// AttachedFile is one file handed to admission beside a text, not inside a
// provider wire body: the SDK admit()'s files (v1.49 lane files). Data is
// the file's bytes, standard base64.
type AttachedFile struct {
	Filename  string
	MediaType string
	Data      string
}

// AttachedFamily is the label family of an AttachedFile
// ("block:file:<media>[:status...]").
const AttachedFamily = "block:file"

// AttachedRead is what ReadAttachedFiles read: the text of each file read
// (Texts, in order, non-blank), the Files labels (as Admission.Files) and
// the Unaccounted labels (as Admission.Unaccounted), both sorted and
// distinct.
type AttachedRead struct {
	Texts       []string
	Files       []string
	Unaccounted []string
}

// ReadAttachedFiles reads files under the same rules and request budget as
// the files inside a wire body (fileReader.decide), so the SDK admit and the
// AI gateway judge a file the same way.
func ReadAttachedFiles(files []AttachedFile, opts ViewOptions) AttachedRead {
	r := newFileReader(opts)
	unacc := map[string]bool{}
	var out AttachedRead
	for _, f := range files {
		declared := MediaUnknown
		if strings.TrimSpace(f.MediaType) != "" {
			declared = closedMedia(f.MediaType)
		}
		ref := &fileRef{family: AttachedFamily, declared: declared, fromExt: extMedia(f.Filename), inline: true, payload: f.Data, isBase64: true}
		for _, p := range r.resolve(ref) {
			switch {
			case p.kind == partText && strings.TrimSpace(p.text) != "":
				out.Texts = append(out.Texts, p.text)
			case p.kind == partOther:
				unacc[p.name] = true
			}
		}
	}
	out.Files = r.labels()
	if len(unacc) > 0 {
		out.Unaccounted = sortedKeys(unacc)
	}
	return out
}
