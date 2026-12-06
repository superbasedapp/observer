package docextract

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
)

// zipdoc.go - zip-carried documents: OOXML (DOCX, XLSX, PPTX), OpenDocument
// (ODT, ODS, ODP) and EPUB. The container is opened with archive/zip from
// memory (a prepended stub is tolerated, as archive/zip does), its entry
// count bounded (MaxEntries), every entry inflated through a reader bounded
// by what is left of MaxDecompressedBytes (the declared size is never
// trusted), and a duplicate entry name refused (which copy the provider reads
// is not known). An entry another part references by URL is never fetched.

// zipDoc is an opened container.
type zipDoc struct {
	files map[string]*zip.File
	names []string
	o     *out
}

// zipDirSignature starts every central directory header.
var zipDirSignature = []byte("PK\x01\x02")

// openZip opens data under o's bounds. The entry bound is checked before
// archive/zip reads the central directory: every header it builds starts
// with the directory signature at a place of its own, so the signature's
// count bounds the entries from above (r4 sweep: a 29 MiB directory of
// 600000 entries cost 134 MiB of headers before the bound was checked). A
// file whose stored data happens to hold the signature more often than
// MaxEntries is refused as too large.
func openZip(data []byte, o *out) (*zipDoc, error) {
	if !o.scanned(len(data)) {
		return nil, errStop
	}
	if bytes.Count(data, zipDirSignature) > o.lim.MaxEntries {
		return nil, &failure{status: StatusTooLarge, reason: ReasonEntries}
	}
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, malformed(ReasonFormat)
	}
	if r == nil {
		return nil, malformed(ReasonFormat)
	}
	if len(r.File) > o.lim.MaxEntries {
		return nil, &failure{status: StatusTooLarge, reason: ReasonEntries}
	}
	z := &zipDoc{files: make(map[string]*zip.File, len(r.File)), o: o}
	for _, f := range r.File {
		// Each entry's header, its name and extra fields, and its slots in
		// the table and the name list: kept for the read.
		if !o.tick() || !o.hold(zipEntryCost+2*int64(len(f.Name))+int64(len(f.Extra)+len(f.Comment))) {
			return nil, errStop
		}
		if _, dup := z.files[f.Name]; dup {
			return nil, malformed(ReasonFormat)
		}
		z.files[f.Name] = f
		z.names = append(z.names, f.Name)
	}
	sort.Strings(z.names)
	return z, nil
}

// zipEntryCost is what one entry's header (a zip.File) and its table slots
// keep, beside its name.
const zipEntryCost = 256

// has reports an entry.
func (z *zipDoc) has(name string) bool { _, ok := z.files[name]; return ok }

// errZipEncrypted is an entry protected by zip encryption.
var errZipEncrypted = &failure{status: StatusEncrypted, reason: ReasonFormat}

// drop releases an entry read returned: the caller no longer keeps it.
func (z *zipDoc) drop(b []byte) { z.o.release(int64(cap(b))) }

// read inflates one entry under the decompressed bound. A missing entry is
// (nil, false, nil). The entry's bytes are held on the meter before they
// are allocated: the caller drops them (drop) once it has read them.
func (z *zipDoc) read(name string) ([]byte, bool, error) {
	f, ok := z.files[name]
	if !ok {
		return nil, false, nil
	}
	if f.Flags&0x1 != 0 {
		return nil, true, errZipEncrypted
	}
	room := z.o.room()
	if room == 0 {
		z.o.stop(ReasonBytes)
		return nil, true, errStop
	}
	// archive/zip fails an entry whose inflated size is not the one its
	// header declares, so the declared size is the size: an entry declaring
	// more than is left is over the bound before a byte is inflated, and
	// one within it is read into a buffer of exactly that size (r4 sweep:
	// a growing buffer left up to four times the entry in garbage).
	size := f.UncompressedSize64
	if size > uint64(room) {
		z.o.inflate(room + 1)
		return nil, true, errStop
	}
	rc, err := f.Open()
	if err != nil {
		return nil, true, malformed(ReasonFormat)
	}
	defer func() { _ = rc.Close() }()
	if !z.o.hold(int64(size)) {
		return nil, true, errStop
	}
	b := make([]byte, size)
	fail := func(err error) ([]byte, bool, error) {
		z.drop(b)
		return nil, true, err
	}
	for got := 0; got < len(b); {
		n, err := rc.Read(b[got:min(len(b), got+zipReadChunk)])
		got += n
		if !z.o.scanned(n) {
			return fail(errStop)
		}
		if err != nil && got < len(b) {
			return fail(malformed(ReasonFormat))
		}
	}
	// The end of the entry: archive/zip checks its CRC and size here.
	var end [1]byte
	if n, err := rc.Read(end[:]); n != 0 || err != io.EOF {
		return fail(malformed(ReasonFormat))
	}
	if !z.o.inflate(int64(len(b))) {
		return fail(errStop)
	}
	return b, true, nil
}

// zipReadChunk is the bytes an entry read inflates between two ticks.
const zipReadChunk = 64 * workUnit

// prefixed is every entry under prefix whose name ends in suffix, in
// natural order (slide2 before slide10).
func (z *zipDoc) prefixed(prefix, suffix string) []string {
	var out []string
	for _, n := range z.names {
		if !z.o.tick() {
			break
		}
		if strings.HasPrefix(n, prefix) && strings.HasSuffix(n, suffix) && !strings.Contains(n[len(prefix):], "/") {
			out = append(out, n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return naturalLess(out[i], out[j]) })
	return out
}

// naturalLess orders names by their first run of digits as a number.
func naturalLess(a, b string) bool {
	na, pa := firstNumber(a)
	nb, pb := firstNumber(b)
	if pa == pb && na != nb {
		return na < nb
	}
	return a < b
}

func firstNumber(s string) (int, string) {
	i := strings.IndexAny(s, "0123456789")
	if i < 0 {
		return -1, s
	}
	j := i
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	n, err := strconv.Atoi(s[i:min(j, i+9)])
	if err != nil {
		return -1, s
	}
	return n, s[:i]
}

// classify is the format a container's entries name.
func (z *zipDoc) classify() Format {
	if b, ok, err := z.read("mimetype"); ok && err == nil {
		defer z.drop(b)
		switch strings.TrimSpace(string(b)) {
		case "application/vnd.oasis.opendocument.text":
			return FormatODT
		case "application/vnd.oasis.opendocument.spreadsheet":
			return FormatODS
		case "application/vnd.oasis.opendocument.presentation":
			return FormatODP
		case "application/epub+zip":
			return FormatEPUB
		}
	}
	switch {
	case z.has("word/document.xml"):
		return FormatDOCX
	case z.has("xl/workbook.xml"):
		return FormatXLSX
	case z.has("ppt/presentation.xml"):
		return FormatPPTX
	}
	return FormatZip
}

// extractZip opens data, checks it is the declared container format
// (FormatZip accepts any document it classifies) and reads it.
func extractZip(data []byte, declared Format, o *out) (Format, error) {
	z, err := openZip(data, o)
	if err != nil {
		return declared, err
	}
	got := z.classify()
	if got == FormatZip {
		return got, &failure{status: StatusUnsupported, reason: ReasonArchive}
	}
	if declared != FormatZip && declared != got {
		return got, malformed(ReasonFormat)
	}
	reader := zipReaders[got]
	if err := reader(z); err != nil {
		return got, err
	}
	z.noteUnreadEntries()
	return got, nil
}

// minMediaBytes is the smallest picture counted as one that may carry text
// a person would read (a smaller one is an icon, a bullet or a rule).
const minMediaBytes = 2048

// unreadEntry is one rule of the container's unread parts: an entry the
// predicate matches is content the read did not render as text, and makes
// the read partial with the reason (r3 files S3: content dropped is never
// reported as read). Walked top-down, first match wins.
var unreadEntry = []struct {
	match  func(name string, size uint64) bool
	reason string
}{
	// A document's own thumbnail is a render of the text already read.
	{func(n string, _ uint64) bool {
		return strings.HasPrefix(n, "docProps/thumbnail") || strings.HasPrefix(n, "Thumbnails/")
	}, ""},
	// Embedded objects: another workbook, a document, an OLE object.
	{func(n string, _ uint64) bool { return strings.Contains(n, "/embeddings/") }, ReasonEmbedded},
	// Pictures: their pixels are not read.
	{func(n string, size uint64) bool {
		return size >= minMediaBytes && (strings.Contains(n, "/media/") || strings.HasPrefix(n, "Pictures/") || isImageName(n))
	}, ReasonImages},
}

// isImageName reports an entry named as a picture.
func isImageName(n string) bool {
	switch strings.ToLower(path.Ext(n)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".emf", ".wmf", ".svg":
		return true
	}
	return false
}

// noteUnreadEntries notes the first unread-entry reason the container's
// entries give.
func (z *zipDoc) noteUnreadEntries() {
	for _, n := range z.names {
		if !z.o.tick() {
			return
		}
		f := z.files[n]
		for _, r := range unreadEntry {
			if r.match(n, f.UncompressedSize64) {
				if r.reason != "" {
					z.o.note(r.reason)
				}
				break
			}
		}
	}
}

// ooxmlExtraParts are the text-bearing parts an OOXML package keeps beside
// its body (charts, SmartArt diagram data, drawings' text boxes and
// comments), read after it, for the part prefix of each format.
func ooxmlExtraParts(z *zipDoc, root string) []string {
	prefixes := []string{root + "/charts/chart", root + "/diagrams/data", root + "/drawings/drawing"}
	switch root {
	case "xl":
		prefixes = append(prefixes, "xl/comments")
	case "ppt":
		prefixes = append(prefixes, "ppt/comments/comment")
	}
	// (A Word package's comments.xml is one of docxParts.)
	var out []string
	for _, p := range prefixes {
		out = append(out, z.prefixed(p, ".xml")...)
	}
	return out
}

// extraCollector reads an extra OOXML part's text: DrawingML runs (a:t),
// chart values and category names (c:v), and a comment's text (p:text,
// t).
func extraCollector(o *out) func() *textCollector {
	return func() *textCollector {
		return &textCollector{
			o:          o,
			textElems:  set("t", "v", "text"),
			breakElems: set("br"),
			blockElems: set("p", "pt", "ser", "cm", "comment"),
		}
	}
}

// zipReaders reads each zip-carried format (table, CLAUDE.md rule 5).
var zipReaders = map[Format]func(*zipDoc) error{
	FormatDOCX: readDOCX,
	FormatXLSX: readXLSX,
	FormatPPTX: readPPTX,
	FormatODT:  readODF,
	FormatODS:  readODF,
	FormatODP:  readODF,
	FormatEPUB: readEPUB,
}

// readParts walks each named part through the collector a fresh build
// returns, a blank line between parts, at most MaxParts parts.
func (z *zipDoc) readParts(names []string, build func() *textCollector) error {
	for i, n := range names {
		if i >= z.o.lim.MaxParts {
			z.o.stop(ReasonParts)
			return errStop
		}
		b, ok, err := z.read(n)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if i > 0 {
			z.o.newline()
			z.o.write("\n")
		}
		err = walkXML(b, z.o, build().handler())
		z.drop(b)
		if err != nil {
			return err
		}
	}
	return nil
}

// --- OOXML ---------------------------------------------------------------------

// docxParts is the order a DOCX's text parts are read in: the body, then
// headers, footers, footnotes, endnotes and comments.
func docxParts(z *zipDoc) []string {
	parts := []string{"word/document.xml"}
	parts = append(parts, z.prefixed("word/header", ".xml")...)
	parts = append(parts, z.prefixed("word/footer", ".xml")...)
	for _, n := range []string{"word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"} {
		if z.has(n) {
			parts = append(parts, n)
		}
	}
	return parts
}

func readDOCX(z *zipDoc) error {
	build := func() *textCollector {
		return &textCollector{
			o:          z.o,
			textElems:  set("t", "delText"),
			tabElems:   set("tab"),
			breakElems: set("br", "cr"),
			blockElems: set("p", "tr"),
			cellElems:  set("tc"),
			// An altChunk is a part Word renders from another format
			// (HTML, RTF, another document): its text is not read here.
			onStart: func(local string) {
				if local == "altChunk" || local == "subDoc" {
					z.o.note(ReasonEmbedded)
				}
			},
		}
	}
	if err := z.readParts(docxParts(z), build); err != nil {
		return err
	}
	return z.readParts(ooxmlExtraParts(z, "word"), extraCollector(z.o))
}

func readPPTX(z *zipDoc) error {
	build := func() *textCollector {
		return &textCollector{
			o:          z.o,
			textElems:  set("t"),
			breakElems: set("br"),
			blockElems: set("p"),
			cellElems:  set("tc"),
		}
	}
	parts := append(z.prefixed("ppt/slides/slide", ".xml"), z.prefixed("ppt/notesSlides/notesSlide", ".xml")...)
	if err := z.readParts(parts, build); err != nil {
		return err
	}
	return z.readParts(ooxmlExtraParts(z, "ppt"), extraCollector(z.o))
}

// readXLSX reads the shared strings, then every sheet's cells, a tab between
// cells and a line per row.
func readXLSX(z *zipDoc) error {
	shared, err := xlsxSharedStrings(z)
	if err != nil {
		return err
	}
	sheets := z.prefixed("xl/worksheets/sheet", ".xml")
	for i, n := range sheets {
		if i >= z.o.lim.MaxParts {
			z.o.stop(ReasonParts)
			return errStop
		}
		b, _, err := z.read(n)
		if err != nil {
			return err
		}
		if i > 0 {
			z.o.newline()
			z.o.write("\n")
		}
		err = xlsxSheet(b, shared, z.o)
		z.drop(b)
		if err != nil {
			return err
		}
	}
	return z.readParts(ooxmlExtraParts(z, "xl"), extraCollector(z.o))
}

// maxSharedStrings bounds a workbook's shared string table (Excel's own
// sheets hold at most 1048576 rows).
const maxSharedStrings = 1 << 20

// xlsxSharedStrings is the workbook's shared string table. Each string is
// held on the meter as it is kept (the table stays for the read).
func xlsxSharedStrings(z *zipDoc) ([]string, error) {
	b, ok, err := z.read("xl/sharedStrings.xml")
	if err != nil || !ok {
		return nil, err
	}
	defer z.drop(b)
	var out []string
	var cur strings.Builder
	inT, inSI := 0, false
	size := 0
	err = walkXML(b, z.o, xmlHandler{
		start: func(local string, _ []xmlAttr) {
			switch local {
			case "si":
				inSI = true
				cur.Reset()
			case "t":
				inT++
			}
		},
		end: func(local string) {
			switch local {
			case "si":
				inSI = false
				if len(out) >= maxSharedStrings {
					// r4 sweep: millions of empty <si/> (five bytes each)
					// kept a string header apiece, hundreds of MiB.
					z.o.stop(ReasonBytes)
					return
				}
				if !z.o.hold(costStr + costElem + int64(cur.Len())) {
					return
				}
				out = append(out, cur.String())
			case "t":
				inT--
			}
		},
		text: func(s string) {
			if inSI && inT > 0 && size+len(s) <= z.o.lim.MaxChars {
				cur.WriteString(s)
				size += len(s)
			}
		},
	})
	return out, err
}

// xlsxSheet writes one sheet's cells.
func xlsxSheet(b []byte, shared []string, o *out) error {
	var cellType string
	var val strings.Builder
	inV, inT, inF := false, 0, false
	cells := 0
	return walkXML(b, o, xmlHandler{
		start: func(local string, attrs []xmlAttr) {
			switch local {
			case "row":
				cells = 0
			case "c":
				cellType = attr(attrs, "t")
				val.Reset()
			case "v":
				inV = true
			case "t":
				inT++
			case "f":
				inF = true
			}
		},
		end: func(local string) {
			switch local {
			case "row":
				o.newline()
			case "c":
				s := val.String()
				if cellType == "s" {
					if i, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && i >= 0 && i < len(shared) {
						s = shared[i]
					} else {
						s = ""
					}
				}
				if s != "" {
					if cells > 0 {
						o.write("\t")
					}
					o.write(s)
					cells++
				}
			case "v":
				inV = false
			case "t":
				inT--
			case "f":
				inF = false
			}
		},
		text: func(s string) {
			if !inF && (inV || inT > 0) && val.Len() < o.lim.MaxChars {
				val.WriteString(s)
			}
		},
	})
}

// --- OpenDocument --------------------------------------------------------------

// readODF reads content.xml (refusing an encrypted package, whose manifest
// carries encryption data).
func readODF(z *zipDoc) error {
	m, ok, err := z.read("META-INF/manifest.xml")
	if err != nil {
		return err
	}
	encrypted := ok && bytes.Contains(m, []byte("encryption-data"))
	z.drop(m)
	if encrypted {
		return &failure{status: StatusEncrypted, reason: ReasonFormat}
	}
	for _, n := range z.names {
		if !z.o.tick() {
			return errStop
		}
		if strings.HasPrefix(n, "Object ") || strings.HasPrefix(n, "ObjectReplacements/") {
			// An embedded object (a chart, a formula, another document)
			// keeps its own content file, not read here.
			if strings.HasSuffix(n, "/content.xml") {
				z.o.note(ReasonEmbedded)
			}
		}
	}
	if !z.has("content.xml") {
		return malformed(ReasonFormat)
	}
	build := func() *textCollector {
		return &textCollector{
			o:          z.o,
			textElems:  set("p", "h"),
			tabElems:   set("tab"),
			breakElems: set("line-break"),
			blockElems: set("p", "h", "table-row", "list-item"),
			cellElems:  set("table-cell"),
			skipElems:  set("binary-data", "tracked-changes"),
			spaceElem:  "s",
		}
	}
	return z.readParts([]string{"content.xml"}, build)
}

// --- EPUB ----------------------------------------------------------------------

// readEPUB reads the spine's documents in order as HTML text. A spine
// document listed in META-INF/encryption.xml (DRM, not font obfuscation)
// makes the book encrypted.
func readEPUB(z *zipDoc) error {
	opfPath, err := epubRootfile(z)
	if err != nil {
		return err
	}
	encrypted, err := epubEncrypted(z)
	if err != nil {
		return err
	}
	b, ok, err := z.read(opfPath)
	if err != nil {
		return err
	}
	if !ok {
		return malformed(ReasonFormat)
	}
	defer z.drop(b)
	// The manifest names at most one item per entry and the spine at most
	// MaxParts chapters: past either, the package is over its bound (r4
	// sweep: a manifest of millions of items, or a spine of millions of
	// itemrefs, was kept whole).
	hrefs := map[string]string{}
	var spine []string
	if err := walkXML(b, z.o, xmlHandler{start: func(local string, attrs []xmlAttr) {
		switch local {
		case "item":
			if len(hrefs) >= z.o.lim.MaxEntries {
				z.o.stop(ReasonEntries)
				return
			}
			id, href := attr(attrs, "id"), attr(attrs, "href")
			if !z.o.hold(costEntry + int64(len(id)+len(href))) {
				return
			}
			hrefs[id] = href
		case "itemref":
			if len(spine) > z.o.lim.MaxParts {
				z.o.stop(ReasonParts)
				return
			}
			idref := attr(attrs, "idref")
			if !z.o.hold(costStr + costElem + int64(len(idref))) {
				return
			}
			spine = append(spine, idref)
		}
	}}); err != nil {
		return err
	}
	dir := path.Dir(opfPath)
	read := map[string]bool{}
	for i, id := range spine {
		if i >= z.o.lim.MaxParts {
			z.o.stop(ReasonParts)
			return errStop
		}
		href, ok := hrefs[id]
		if !ok || href == "" {
			continue
		}
		name := resolveHref(dir, href)
		if encrypted[name] {
			return &failure{status: StatusEncrypted, reason: ReasonFormat}
		}
		if read[name] {
			// A chapter the spine names again is read once (r4 sweep: one
			// chapter named a thousand times was inflated a thousand
			// times).
			continue
		}
		if !z.o.hold(costEntry + int64(len(name))) {
			return errStop
		}
		read[name] = true
		doc, ok, err := z.read(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if i > 0 {
			z.o.newline()
			z.o.write("\n")
		}
		err = htmlText(doc, z.o)
		z.drop(doc)
		if err != nil {
			return err
		}
	}
	return nil
}

// epubRootfile is the package document container.xml names.
func epubRootfile(z *zipDoc) (string, error) {
	b, ok, err := z.read("META-INF/container.xml")
	if err != nil {
		return "", err
	}
	if !ok {
		return "", malformed(ReasonFormat)
	}
	defer z.drop(b)
	var root string
	if err := walkXML(b, z.o, xmlHandler{start: func(local string, attrs []xmlAttr) {
		if local == "rootfile" && root == "" {
			root = attr(attrs, "full-path")
		}
	}}); err != nil {
		return "", err
	}
	if root == "" {
		return "", malformed(ReasonFormat)
	}
	return path.Clean(root), nil
}

// epubEncrypted is the set of entries encryption.xml names under a cipher
// other than the IDPF / Adobe font obfuscation algorithms.
func epubEncrypted(z *zipDoc) (map[string]bool, error) {
	out := map[string]bool{}
	b, ok, err := z.read("META-INF/encryption.xml")
	if err != nil || !ok {
		return out, err
	}
	defer z.drop(b)
	var alg string
	err = walkXML(b, z.o, xmlHandler{start: func(local string, attrs []xmlAttr) {
		switch local {
		case "EncryptionMethod":
			alg = attr(attrs, "Algorithm")
		case "CipherReference":
			if alg != "http://www.idpf.org/2008/embedding" && alg != "http://ns.adobe.com/pdf/enc#RC" {
				if len(out) >= z.o.lim.MaxEntries {
					z.o.stop(ReasonEntries)
					return
				}
				name := resolveHref("", attr(attrs, "URI"))
				if !z.o.hold(costEntry + int64(len(name))) {
					return
				}
				out[name] = true
			}
		}
	}})
	return out, err
}

// resolveHref is a manifest href as an entry name: relative to dir,
// percent-decoded, cleaned, never above the root.
func resolveHref(dir, href string) string {
	if i := strings.IndexAny(href, "#?"); i >= 0 {
		href = href[:i]
	}
	if u, err := pathUnescape(href); err == nil {
		href = u
	}
	p := path.Clean(path.Join(dir, href))
	return strings.TrimPrefix(p, "/")
}

// pathUnescape decodes %XX escapes.
func pathUnescape(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", errors.New("bad escape")
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", err
		}
		b.WriteByte(byte(v))
		i += 2
	}
	return b.String(), nil
}
