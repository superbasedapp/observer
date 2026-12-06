package docextract

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
)

// rtf.go - Rich Text Format: the document's text, with \par and \line as
// line ends, \tab as a tab, \'hh as a Windows-1252 byte and \uN as a Unicode
// character (its \ucN fallback skipped). Destinations that are not body text
// (the font, colour and style tables, document info, field instructions,
// bookmarks, any \* destination but a comment) are skipped. Headers,
// footers, footnotes and comments (\*\annotation) are text a reader sees
// and are read (r3 files S3). An embedded object (\object) is not read and
// makes the read partial (embedded), as does a picture (\pict: its pixels
// are not read, images). Group nesting is bounded (MaxNesting x 4).

// rtfSkipDest are destinations whose content is not body text.
var rtfSkipDest = set("fonttbl", "colortbl", "stylesheet", "info", "fldinst", "listtable",
	"listoverridetable", "rsidtbl", "generator", "xmlnstbl", "themedata", "colorschememapping",
	"latentstyles", "datastore", "filetbl", "revtbl", "bkmkstart", "bkmkend", "nonshppict", "mmathPr",
	"atnid", "atnauthor", "atndate", "atnref")

// rtfReadStar are the \* destinations whose content is text a reader sees
// (a comment's body), read although \* marks them ignorable.
var rtfReadStar = set("annotation")

// extractRTF reads an RTF file.
//
//nolint:gocyclo // one case per RTF token kind (group, control word, symbol, text) in one scanner loop.
func extractRTF(data []byte, o *out) error {
	body := bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))
	if !bytes.HasPrefix(body, []byte("{\\rtf")) {
		return malformed(ReasonFormat)
	}
	// The string copy of the input, held while it is read.
	if !o.hold(int64(len(body))) {
		return errStop
	}
	defer o.release(int64(len(body)))
	s := string(body)
	type group struct {
		skip bool
		uc   int
		// star: the group opened with \* and its destination word is next;
		// parentSkip is the enclosing group's skip, restored for a \*
		// destination that is read (rtfReadStar).
		star, parentSkip bool
	}
	stack := []group{{uc: 1}}
	maxDepth := o.lim.MaxNesting * 4
	// What the group stack holds, released as groups close.
	var groups int64
	defer func() { o.release(groups) }()
	pendingSkip := 0 // chars to skip after \uN
	i := 0
	for i < len(s) {
		if !o.tick() {
			return errStop
		}
		top := &stack[len(stack)-1]
		c := s[i]
		switch c {
		case '{':
			if len(stack) >= maxDepth {
				return malformed(ReasonDepth)
			}
			if !o.hold(rtfGroupCost) {
				return errStop
			}
			groups += rtfGroupCost
			stack = append(stack, group{skip: top.skip, uc: top.uc, parentSkip: top.skip})
			i++
			// A \* destination is not body text, unless its word names one
			// a reader sees (rtfReadStar).
			if strings.HasPrefix(s[i:], "\\*") {
				stack[len(stack)-1].skip = true
				stack[len(stack)-1].star = true
				i += 2
			}
			continue
		case '}':
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
				o.release(rtfGroupCost)
				groups -= rtfGroupCost
			}
			i++
			pendingSkip = 0
			continue
		case '\r', '\n':
			i++
			continue
		case '\\':
			word, param, hasParam, n := rtfControl(s[i:])
			i += n
			if pendingSkip > 0 && word != "" {
				pendingSkip--
				continue
			}
			if top.star && word != "" {
				top.star = false
				if rtfReadStar[word] {
					top.skip = top.parentSkip
					continue
				}
			}
			switch {
			case word == "":
				// a control symbol: \\, \{, \} are the character
				if n >= 2 && !top.skip {
					switch s[i-1] {
					case '\\', '{', '}':
						o.write(s[i-1 : i])
					case '~':
						o.write(" ")
					case '_':
						o.write("-")
					}
				}
			case word == "'":
				if !top.skip {
					o.write(cp1252(byte(param)))
				}
			case word == "u":
				if !top.skip {
					r := rune(param)
					if r < 0 {
						r += 65536
					}
					if utf8.ValidRune(r) {
						o.write(string(r))
					}
				}
				pendingSkip = top.uc
			case word == "uc" && hasParam:
				top.uc = min(max(param, 0), 8)
			case word == "par" || word == "line" || word == "sect" || word == "page" || word == "row":
				if !top.skip {
					o.write("\n")
				}
			case word == "tab" || word == "cell":
				if !top.skip {
					o.write("\t")
				}
			case word == "object" || word == "objdata":
				top.skip = true
				if word == "object" {
					o.note(ReasonEmbedded)
				}
			case word == "pict":
				top.skip = true
				o.note(ReasonImages)
			case rtfSkipDest[word]:
				top.skip = true
			}
			continue
		}
		if pendingSkip > 0 {
			pendingSkip--
			i++
			continue
		}
		// plain text up to the next control character, weighed by its
		// length and decoded only up to the char room (r4 sweep: a 30 MB
		// run of Windows-1252 bytes was decoded whole, 90 MB, and weighed
		// as one unit)
		j := i
		for j < len(s) && s[j] != '\\' && s[j] != '{' && s[j] != '}' && s[j] != '\r' && s[j] != '\n' {
			j++
		}
		if !o.scanned(j - i) {
			return errStop
		}
		if !top.skip {
			o.write(toValidUTF8(s[i:j], o.charsRoom(), o.meter))
		}
		i = j
		if o.stopped {
			return errStop
		}
	}
	return nil
}

// rtfControl parses the control word or symbol at s[0] == '\\': its word
// ("" for a symbol, "'" for a hex byte), its numeric parameter and the bytes
// consumed.
func rtfControl(s string) (word string, param int, hasParam bool, n int) {
	if len(s) < 2 {
		return "", 0, false, len(s)
	}
	if s[1] == '\'' {
		if len(s) >= 4 {
			if v, err := strconv.ParseUint(s[2:4], 16, 8); err == nil {
				return "'", int(v), true, 4
			}
		}
		return "", 0, false, 2
	}
	if !isASCIILetter(s[1]) {
		return "", 0, false, 2
	}
	j := 1
	for j < len(s) && j < 33 && isASCIILetter(s[j]) {
		j++
	}
	word = s[1:j]
	k := j
	if k < len(s) && s[k] == '-' {
		k++
	}
	d := k
	for d < len(s) && d-k < 10 && s[d] >= '0' && s[d] <= '9' {
		d++
	}
	if d > k {
		v, err := strconv.Atoi(s[j:d])
		if err == nil {
			param, hasParam = v, true
		}
		k = d
	} else {
		k = j
	}
	if k < len(s) && s[k] == ' ' {
		k++ // the delimiting space belongs to the control word
	}
	return word, param, hasParam, k
}

func isASCIILetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

// cp1252 is one Windows-1252 byte as UTF-8.
func cp1252(b byte) string {
	r := charmap.Windows1252.DecodeByte(b)
	if r == utf8.RuneError || r == 0 {
		return ""
	}
	return string(r)
}

// toValidUTF8 decodes bytes that are not valid UTF-8 as Windows-1252,
// stopping once more than room bytes are built (the walk is charged on m;
// the text is held by the caller's write).
func toValidUTF8(s string, room int, m *meter) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() <= room; i++ {
		if i%workUnit == 0 && !m.tick() {
			break
		}
		b.WriteString(cp1252(s[i]))
	}
	return b.String()
}

// rtfGroupCost is what one open group keeps on the stack.
const rtfGroupCost = 16
