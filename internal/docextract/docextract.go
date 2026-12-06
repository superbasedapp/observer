package docextract

import (
	"bytes"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// Status is what an extraction managed: the closed vocabulary a caller maps
// onto its own labels.
type Status string

// The closed status vocabulary.
const (
	// StatusRead: every part of the file the format defines as text was
	// read.
	StatusRead Status = "read"
	// StatusPartial: text was read, but a bound (Reason) stopped the read, or
	// part of the file could not be rendered as text (image-only pages,
	// glyphs with no Unicode mapping, an embedded chunk). Text holds what
	// was read.
	StatusPartial Status = "partial"
	// StatusUnsupported: a format this package does not read (legacy binary
	// Office, an image, a plain zip archive).
	StatusUnsupported Status = "unsupported"
	// StatusMalformed: the bytes are not a well-formed file of the format,
	// or they declare something this package refuses (an XML entity
	// declaration, a nesting past the bound, a duplicate zip entry).
	StatusMalformed Status = "malformed"
	// StatusEncrypted: the file is encrypted or DRM-protected.
	StatusEncrypted Status = "encrypted"
	// StatusTooLarge: the file is over the input bound, or its structure
	// (zip entries, PDF objects) is over a bound before any text is read.
	StatusTooLarge Status = "too_large"
)

// Statuses is the closed status vocabulary, for a caller that pins its own
// label table against it.
var Statuses = []Status{StatusRead, StatusPartial, StatusUnsupported, StatusMalformed, StatusEncrypted, StatusTooLarge}

// Reason names, closed and content-free, why a read was partial or failed.
const (
	ReasonChars        = "chars"         // extracted text reached MaxChars
	ReasonPages        = "pages"         // a PDF over MaxPages
	ReasonParts        = "parts"         // slides, sheets or chapters over MaxParts
	ReasonBytes        = "bytes"         // decompressed bytes over MaxDecompressedBytes
	ReasonInput        = "input"         // input over MaxInputBytes
	ReasonEntries      = "entries"       // zip entries over MaxEntries
	ReasonObjects      = "objects"       // PDF objects over MaxObjects
	ReasonDepth        = "depth"         // XML or PDF nesting over its bound
	ReasonTime         = "time"          // the wall-time bound
	ReasonImages       = "images"        // a PDF page drawn from images alone
	ReasonGlyphs       = "glyphs"        // PDF text with no Unicode mapping
	ReasonEmbedded     = "embedded"      // a chunk the document renders from another format
	ReasonEntity       = "entity"        // an XML entity declaration
	ReasonLegacyOffice = "legacy_office" // .doc, .xls, .ppt (OLE compound file)
	ReasonFormat       = "format"        // the bytes are not the declared format
	ReasonArchive      = "archive"       // a zip that is no known document
	ReasonNotText      = "not_text"      // not valid text (invalid UTF-8, NUL bytes)
	ReasonFilter       = "filter"        // a PDF stream filter this package does not decode
)

// Reasons is the closed reason vocabulary.
var Reasons = []string{
	ReasonChars, ReasonPages, ReasonParts, ReasonBytes, ReasonInput, ReasonEntries, ReasonObjects,
	ReasonDepth, ReasonTime, ReasonImages, ReasonGlyphs, ReasonEmbedded, ReasonEntity,
	ReasonLegacyOffice, ReasonFormat, ReasonArchive, ReasonNotText, ReasonFilter,
}

// Format is a file format this package knows, closed.
type Format string

// The closed format vocabulary.
const (
	FormatUnknown Format = ""
	FormatText    Format = "text" // plain text, Markdown, CSV, TSV, JSON, XML, YAML, source code
	FormatHTML    Format = "html"
	FormatRTF     Format = "rtf"
	FormatPDF     Format = "pdf"
	FormatDOCX    Format = "docx"
	FormatXLSX    Format = "xlsx"
	FormatPPTX    Format = "pptx"
	FormatODT     Format = "odt"
	FormatODS     Format = "ods"
	FormatODP     Format = "odp"
	FormatEPUB    Format = "epub"
	// FormatZip is any zip container: Extract classifies it by its entries.
	FormatZip Format = "zip"
	// FormatOLE is an OLE compound file: legacy binary Office, or an
	// encrypted OOXML package (never read).
	FormatOLE Format = "ole"
	// FormatImage is an image (never read: the check reads text).
	FormatImage Format = "image"
)

// zipFormats are the formats carried in a zip container.
var zipFormats = map[Format]bool{FormatDOCX: true, FormatXLSX: true, FormatPPTX: true, FormatODT: true, FormatODS: true, FormatODP: true, FormatEPUB: true, FormatZip: true}

// mediaFormats is the closed media type table: the canonical media types a
// caller names, and the format each is read as. A media type absent here is
// not readable. Canonical spellings only: a caller resolves aliases first.
var mediaFormats = map[string]Format{
	"text/plain":                FormatText,
	"text/markdown":             FormatText,
	"text/csv":                  FormatText,
	"text/tab-separated-values": FormatText,
	"application/json":          FormatText,
	"application/xml":           FormatText,
	"text/xml":                  FormatText,
	"application/yaml":          FormatText,
	"text/x-code":               FormatText,
	"text/html":                 FormatHTML,
	"application/rtf":           FormatRTF,
	"application/pdf":           FormatPDF,
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   FormatDOCX,
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         FormatXLSX,
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": FormatPPTX,
	"application/vnd.oasis.opendocument.text":                                   FormatODT,
	"application/vnd.oasis.opendocument.spreadsheet":                            FormatODS,
	"application/vnd.oasis.opendocument.presentation":                           FormatODP,
	"application/epub+zip":          FormatEPUB,
	"application/zip":               FormatZip,
	"application/msword":            FormatOLE,
	"application/vnd.ms-excel":      FormatOLE,
	"application/vnd.ms-powerpoint": FormatOLE,
}

// FormatForMedia is the format a canonical media type is read as
// (FormatUnknown when the table does not name it).
func FormatForMedia(media string) Format { return mediaFormats[media] }

// MediaTypes is every media type the table names, for a caller that pins
// its own vocabulary against it.
func MediaTypes() []string {
	out := make([]string, 0, len(mediaFormats))
	for m := range mediaFormats {
		out = append(out, m)
	}
	return out
}

// Readable reports whether a file of format f can be read at all (a text,
// HTML, RTF, PDF or document-container format).
func Readable(f Format) bool {
	switch f {
	case FormatUnknown, FormatOLE, FormatImage:
		return false
	}
	return true
}

// Compatible reports whether bytes whose signature names sniffed may be read
// as the declared format: the same format, a zip container under any
// zip-carried format, an OLE file under an OOXML format (an encrypted
// package) or under the OLE format itself. Anything else is a mismatch: the
// provider may read the file by its declared type, so the check must not
// read it as another.
func Compatible(declared, sniffed Format) bool {
	switch {
	case declared == sniffed:
		return true
	case sniffed == FormatZip:
		return zipFormats[declared]
	case sniffed == FormatOLE:
		return declared == FormatDOCX || declared == FormatXLSX || declared == FormatPPTX
	}
	return false
}

// SniffWindow is how far into a file Sniff looks for a signature (FILES-4):
// a PDF may carry leading bytes before "%PDF-", and a zip may be prepended
// with text.
const SniffWindow = 1024

// signatures is the closed signature table, walked top-down. at < 0 means
// "anywhere in the first SniffWindow bytes"; otherwise the exact offset.
var signatures = []struct {
	magic  string
	at     int
	format Format
}{
	{"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 0, FormatOLE},
	{"\x89PNG\r\n\x1a\n", 0, FormatImage},
	{"\xFF\xD8\xFF", 0, FormatImage},
	{"GIF8", 0, FormatImage},
	{"{\\rtf", 0, FormatRTF},
	{"%PDF-", -1, FormatPDF},
	{"PK\x03\x04", -1, FormatZip},
	{"PK\x05\x06", -1, FormatZip},
}

// Sniff is the format the first SniffWindow bytes of data name by their
// signature, FormatUnknown when none. A RIFF/WEBP image and a UTF-8 BOM
// before "{\rtf" are recognised too. Text formats have no signature.
func Sniff(data []byte) Format {
	return sniff(data, true)
}

// textKinds are the declared formats whose own bytes may quote another
// format's signature: a Markdown note about PDF headers, an HTML page
// listing zip magic. For them only a signature at the start counts.
var textKinds = map[Format]bool{FormatText: true, FormatHTML: true, FormatRTF: true}

// SniffFor is Sniff for a file declared as the given format: for a text
// kind (text, HTML, RTF) only a signature at the start of the file names
// another format (r3 files nit 2: "%PDF-" quoted in the first KiB of a
// Markdown file is not a PDF); for every other kind it is Sniff.
func SniffFor(data []byte, declared Format) Format {
	return sniff(data, !textKinds[declared])
}

// sniff walks the signature table; anywhere false checks the "anywhere in
// the window" signatures at the start only.
func sniff(data []byte, anywhere bool) Format {
	head := data[:min(len(data), SniffWindow)]
	if len(head) >= 12 && string(head[:4]) == "RIFF" && string(head[8:12]) == "WEBP" {
		return FormatImage
	}
	trimmed := bytes.TrimPrefix(head, []byte("\xEF\xBB\xBF"))
	for _, s := range signatures {
		if s.at >= 0 {
			if bytes.HasPrefix(trimmed, []byte(s.magic)) {
				return s.format
			}
			continue
		}
		if anywhere && bytes.Contains(head, []byte(s.magic)) || !anywhere && bytes.HasPrefix(trimmed, []byte(s.magic)) {
			return s.format
		}
	}
	return FormatUnknown
}

// Limits bounds one extraction. A zero field takes DefaultLimits' value.
type Limits struct {
	// MaxInputBytes bounds the file's own size.
	MaxInputBytes int
	// MaxDecompressedBytes bounds every byte inflated from the file (zip
	// entries, PDF streams), summed.
	MaxDecompressedBytes int64
	// MaxEntries bounds the zip container's entry count.
	MaxEntries int
	// MaxParts bounds the parts read: slides, sheets, chapters, headers.
	MaxParts int
	// MaxPages bounds the PDF pages read.
	MaxPages int
	// MaxObjects bounds the PDF objects indexed.
	MaxObjects int
	// MaxNesting bounds PDF object nesting (arrays, dictionaries) and form
	// XObject recursion.
	MaxNesting int
	// MaxXMLDepth bounds XML element nesting.
	MaxXMLDepth int
	// MaxChars bounds the extracted text, in bytes of UTF-8.
	MaxChars int
	// MaxHeldBytes bounds what one read keeps live at once, across every
	// reader of the document (the per-document meter, meter.go): lexed
	// values, decoded streams, entries, copies, every interpreter frame's
	// operands and the text.
	MaxHeldBytes int64
	// Deadline is the wall-time bound; the zero time is now + DefaultFileTime.
	Deadline time.Time
	// Now is the clock (nil: time.Now); tests inject one.
	Now func() time.Time
}

// Default bounds. Generous enough for an ordinary document a chatbot user
// attaches, small enough that a hostile one costs the gateway at most a few
// seconds and a bounded allocation.
const (
	DefaultMaxInputBytes        = 32 << 20
	DefaultMaxDecompressedBytes = 64 << 20
	DefaultMaxEntries           = 4096
	DefaultMaxParts             = 1024
	DefaultMaxPages             = 2000
	DefaultMaxObjects           = 200000
	DefaultMaxNesting           = 64
	DefaultMaxXMLDepth          = 256
	DefaultMaxChars             = 1 << 20
	DefaultMaxHeldBytes         = 128 << 20
	DefaultFileTime             = 2 * time.Second
)

// DefaultLimits are the default bounds (no deadline: Extract sets now +
// DefaultFileTime).
func DefaultLimits() Limits {
	return Limits{
		MaxInputBytes: DefaultMaxInputBytes, MaxDecompressedBytes: DefaultMaxDecompressedBytes,
		MaxEntries: DefaultMaxEntries, MaxParts: DefaultMaxParts, MaxPages: DefaultMaxPages,
		MaxObjects: DefaultMaxObjects, MaxNesting: DefaultMaxNesting, MaxXMLDepth: DefaultMaxXMLDepth,
		MaxChars: DefaultMaxChars, MaxHeldBytes: DefaultMaxHeldBytes,
	}
}

// withDefaults fills every zero field.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxInputBytes <= 0 {
		l.MaxInputBytes = d.MaxInputBytes
	}
	if l.MaxDecompressedBytes <= 0 {
		l.MaxDecompressedBytes = d.MaxDecompressedBytes
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxParts <= 0 {
		l.MaxParts = d.MaxParts
	}
	if l.MaxPages <= 0 {
		l.MaxPages = d.MaxPages
	}
	if l.MaxObjects <= 0 {
		l.MaxObjects = d.MaxObjects
	}
	if l.MaxNesting <= 0 {
		l.MaxNesting = d.MaxNesting
	}
	if l.MaxXMLDepth <= 0 {
		l.MaxXMLDepth = d.MaxXMLDepth
	}
	if l.MaxChars <= 0 {
		l.MaxChars = d.MaxChars
	}
	if l.MaxHeldBytes <= 0 {
		l.MaxHeldBytes = d.MaxHeldBytes
	}
	if l.Now == nil {
		l.Now = time.Now
	}
	if l.Deadline.IsZero() {
		l.Deadline = l.Now().Add(DefaultFileTime)
	}
	return l
}

// Input is one file to read.
type Input struct {
	// Data is the file's bytes.
	Data []byte
	// Format is the format to read it as: the caller resolves it from the
	// declared media type and Sniff (Compatible). FormatZip classifies the
	// container by its entries.
	Format Format
}

// Result is one extraction's outcome. Text is set for StatusRead and
// StatusPartial only. Reason is one of Reasons, empty for StatusRead.
type Result struct {
	Text   string
	Status Status
	Reason string
	// Format is the format the file was read as (for FormatZip, the format
	// its entries named).
	Format Format
	// Expired: the wall-time bound stopped the read. The outcome then
	// depends on the machine's speed, not the bytes alone (a caller never
	// caches it), and Status is StatusPartial with ReasonTime whatever the
	// parser made of the bytes it reached (r4 nit: a page walk the deadline
	// cut short read as malformed).
	Expired bool
}

// Extract reads in under lim. It never panics on any input: a panic inside
// a parser (a bug) is recovered as StatusMalformed, so a hostile file can
// only ever be unread content.
func Extract(in Input, lim Limits) (res Result) {
	defer func() {
		if recover() != nil {
			res = Result{Status: StatusMalformed, Reason: ReasonFormat, Format: in.Format}
		}
	}()
	return extract(in, lim)
}

// extract is Extract without the recover (the fuzz tests call it, so a
// parser panic fails them).
func extract(in Input, lim Limits) Result {
	lim = lim.withDefaults()
	if len(in.Data) > lim.MaxInputBytes {
		return Result{Status: StatusTooLarge, Reason: ReasonInput, Format: in.Format}
	}
	o := newOut(lim)
	var err error
	format := in.Format
	switch {
	case format == FormatText:
		err = extractText(in.Data, o)
	case format == FormatHTML:
		err = extractHTML(in.Data, o)
	case format == FormatRTF:
		err = extractRTF(in.Data, o)
	case format == FormatPDF:
		err = extractPDF(in.Data, o)
	case zipFormats[format]:
		format, err = extractZip(in.Data, format, o)
	case format == FormatOLE:
		err = oleError(in.Data)
	case format == FormatImage:
		err = &failure{status: StatusUnsupported, reason: ReasonFormat}
	default:
		err = &failure{status: StatusUnsupported, reason: ReasonFormat}
	}
	return o.result(format, err)
}

// failure is a non-read outcome a parser returns.
type failure struct {
	status Status
	reason string
}

func (f *failure) Error() string { return "docextract: " + string(f.status) + ": " + f.reason }

func malformed(reason string) error { return &failure{status: StatusMalformed, reason: reason} }

// errStop is returned by out when a bound stopped the read (out.stopped
// says which).
var errStop = errors.New("docextract: stopped at a bound")

// out collects the extracted text under the char bound; every resource the
// read uses is charged to its one meter (embedded: o.tick, o.hold, o.stop
// and the rest are the meter's).
type out struct {
	*meter
	b strings.Builder
}

func newOut(lim Limits) *out { return &out{meter: newMeter(lim)} }

// write appends s; false once the char bound is reached (the text is cut on
// a rune boundary and the read stops). The text is held bytes too.
func (o *out) write(s string) bool {
	if o.stopped {
		return false
	}
	room := o.lim.MaxChars - o.b.Len()
	cut := len(s)
	if cut > room {
		cut = room
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
	}
	if !o.hold(int64(cut)) {
		return false
	}
	o.b.WriteString(s[:cut])
	if cut < len(s) {
		o.stop(ReasonChars)
		return false
	}
	return true
}

// newline ends a line unless the text is empty or already ends one.
func (o *out) newline() bool {
	if o.b.Len() == 0 {
		return true
	}
	s := o.b.String()
	if strings.HasSuffix(s, "\n") {
		return true
	}
	return o.write("\n")
}

// space separates two words unless the text already ends in white space.
func (o *out) space() bool {
	if o.b.Len() == 0 {
		return true
	}
	s := o.b.String()
	if last := s[len(s)-1]; last == ' ' || last == '\n' || last == '\t' {
		return true
	}
	return o.write(" ")
}

// charsRoom is the text bytes the char bound still lets through.
func (o *out) charsRoom() int { return o.lim.MaxChars - o.b.Len() }

// result is the outcome of a parser that returned err.
func (o *out) result(format Format, err error) Result {
	if o.expired {
		// The deadline cut the read short: what the parser returned after
		// it (a page tree half walked reads as no pages) is not an outcome
		// of the bytes.
		err = nil
	}
	var f *failure
	if errors.As(err, &f) {
		return Result{Status: f.status, Reason: f.reason, Format: format}
	}
	if err != nil && !errors.Is(err, errStop) {
		return Result{Status: StatusMalformed, Reason: ReasonFormat, Format: format}
	}
	text := o.b.String()
	if o.expired {
		return Result{Text: text, Status: StatusPartial, Reason: ReasonTime, Format: format, Expired: true}
	}
	if o.partial != "" {
		return Result{Text: text, Status: StatusPartial, Reason: o.partial, Format: format}
	}
	return Result{Text: text, Status: StatusRead, Format: format}
}

// oleError is the outcome of an OLE compound file: an encrypted OOXML
// package (its EncryptionInfo stream, named in UTF-16LE in the directory) is
// encrypted; anything else is legacy binary Office, unsupported.
func oleError(data []byte) error {
	if bytes.Contains(data, utf16le("EncryptionInfo")) || bytes.Contains(data, utf16le("EncryptedPackage")) {
		return &failure{status: StatusEncrypted, reason: ReasonFormat}
	}
	return &failure{status: StatusUnsupported, reason: ReasonLegacyOffice}
}

// utf16le is s (ASCII) in UTF-16LE.
func utf16le(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	return out
}
