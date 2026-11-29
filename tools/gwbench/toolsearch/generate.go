package toolsearch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// GeneratorSeed and GeneratorTools are the committed fixture's parameters.
const (
	GeneratorSeed  uint64 = 0x5B07170508
	GeneratorTools int    = 508
)

// splitmix64 is the generator's PRNG (no math/rand: its stream is not a
// stable contract across Go releases, and no clock).
type splitmix64 struct{ s uint64 }

func (r *splitmix64) next() uint64 {
	r.s += 0x9e3779b97f4a7c15
	z := r.s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// intn is uniform in [0, n) (n > 0; the modulo bias is irrelevant here).
func (r *splitmix64) intn(n int) int { return int(r.next() % uint64(n)) }

// between is uniform in [lo, hi].
func (r *splitmix64) between(lo, hi int) int { return lo + r.intn(hi-lo+1) }

// pick returns one element of xs.
func (r *splitmix64) pick(xs []string) string { return xs[r.intn(len(xs))] }

// weighted is one row of a size distribution: weight, then the range drawn
// from uniformly.
type weighted struct{ weight, lo, hi int }

// draw walks a distribution table.
func (r *splitmix64) draw(tab []weighted) int {
	total := 0
	for _, w := range tab {
		total += w.weight
	}
	x := r.intn(total)
	for _, w := range tab {
		if x < w.weight {
			return r.between(w.lo, w.hi)
		}
		x -= w.weight
	}
	return tab[len(tab)-1].lo
}

// Synthetic vocabulary: generic business words only (no product, vendor,
// environment or company name; no URL).
var (
	genDomains = []string{
		"billing", "crm", "files", "calendar", "tickets", "inventory", "hr", "analytics", "notes", "chat",
		"deploy", "metrics", "logs", "docs", "forms", "orders", "shipping", "payments", "projects", "assets",
		"contacts", "reports", "surveys", "catalog", "support", "wiki",
	}
	genVerbs = []string{
		"get", "list", "create", "update", "delete", "search", "archive", "restore", "export", "import",
		"sync", "assign", "approve", "reject", "publish", "schedule", "merge", "tag", "comment", "summarize",
	}
	genNouns = []string{
		"invoice", "customer", "record", "file", "folder", "event", "ticket", "item", "employee", "report",
		"query", "note", "message", "channel", "release", "metric", "entry", "document", "form", "order",
		"shipment", "payment", "project", "task", "asset", "contact", "survey", "product", "category", "account",
		"comment", "label", "user", "team", "webhook", "template", "schedule", "attachment", "dashboard", "budget",
	}
	// pluralVerbs act on several items, so their tool names use the plural.
	pluralVerbs = map[string]bool{"list": true, "search": true, "export": true, "import": true, "sync": true, "merge": true}

	// verbLead is the first sentence of a description, per verb.
	verbLead = map[string][]string{
		"get":       {"Fetch one {noun} by its identifier.", "Return the full details of a single {noun}."},
		"list":      {"List {nouns} in the {domain} space, newest first.", "Return a page of {nouns} matching the filters."},
		"create":    {"Create a new {noun} in the {domain} space.", "Add a {noun} and return its identifier."},
		"update":    {"Change fields of an existing {noun}.", "Update a {noun}; unset fields keep their current values."},
		"delete":    {"Delete a {noun}.", "Remove a {noun} permanently after the grace period."},
		"search":    {"Search {nouns} by keyword and filters.", "Find {nouns} whose text matches the query."},
		"archive":   {"Archive a {noun} so it no longer shows in lists.", "Move a {noun} to the archive."},
		"restore":   {"Restore an archived or deleted {noun}.", "Bring back a {noun} from the archive."},
		"export":    {"Export {nouns} as a downloadable file.", "Write {nouns} to an export job and return its status."},
		"import":    {"Import {nouns} from an uploaded file.", "Start an import job that creates or updates {nouns}."},
		"sync":      {"Synchronise {nouns} with the connected source.", "Run a sync of {nouns} and report what changed."},
		"assign":    {"Assign a {noun} to a person or a team.", "Set the owner of a {noun}."},
		"approve":   {"Approve a pending {noun}.", "Mark a {noun} as approved and notify its owner."},
		"reject":    {"Reject a pending {noun} with a reason.", "Decline a {noun} and record why."},
		"publish":   {"Publish a {noun} so others can see it.", "Make a draft {noun} visible to its audience."},
		"schedule":  {"Schedule a {noun} for a later time.", "Plan when a {noun} runs or is sent."},
		"merge":     {"Merge duplicate {nouns} into one.", "Combine two or more {nouns}, keeping the first one's identifier."},
		"tag":       {"Add or remove tags on a {noun}.", "Label a {noun} for filtering."},
		"comment":   {"Add a comment to a {noun}.", "Post a note on a {noun}'s discussion thread."},
		"summarize": {"Summarize a {noun} in a few sentences.", "Return a short plain-text summary of a {noun}."},
	}
	// genSentences are the later sentences a description draws from.
	genSentences = []string{
		"Results are paginated; pass the cursor from the previous page to continue.",
		"The caller needs write access to the {domain} space.",
		"Dates use ISO 8601 in UTC.",
		"Deleted {nouns} stay recoverable for thirty days.",
		"Use this tool when the user asks about a specific {noun}.",
		"Do not use this tool to change {nouns} in bulk; use the export and import tools instead.",
		"Large results are cut to the first 100 entries.",
		"The response includes the {noun} identifier, its status and the time it last changed.",
		"Rate limits apply per account; on a limit error, wait and retry.",
		"Returns an error when the {noun} does not exist or is archived.",
		"Identifiers are opaque strings; never build them by hand.",
		"Supports filtering by status, owner and creation date.",
		"Sending the same request key again does not repeat the change.",
		"Changes are recorded in the {domain} history.",
		"Prefer the search tool when you only know part of the name.",
		"Text fields accept plain text only.",
		"Sorting defaults to the most recently updated {noun}.",
		"Attachments over the size limit are refused.",
		"Archived {nouns} are excluded unless include_archived is true.",
		"Example: to find overdue {nouns}, set status to overdue and sort by due_date.",
		"Owners and admins are notified unless notify is false.",
		"A dry run validates the input and reports what would change without changing it.",
		"Fields the caller cannot see are omitted from the response.",
		"Long text is returned as the first 2000 characters with a flag when cut.",
		"The {noun} keeps its identifier across renames.",
		"Bulk operations stop at the first error and report how many items succeeded.",
		"Times without a zone are read in the account's zone.",
		"Custom fields appear under metadata with their configured names.",
	}
	// genProps is the property table: name pattern, JSON type, descriptions.
	genProps = []propSpec{
		{"{noun}_id", "string", "The {noun} identifier."},
		{"id", "string", "The identifier of the item."},
		{"name", "string", "A short display name."},
		{"title", "string", "The title shown in lists."},
		{"description", "string", "Free text describing the {noun}."},
		{"status", "enum", "Filter or set the status."},
		{"owner_id", "string", "The person who owns the {noun}."},
		{"team_id", "string", "The team the {noun} belongs to."},
		{"limit", "integer", "How many items to return."},
		{"page_size", "integer", "Items per page."},
		{"cursor", "string", "The cursor from the previous page."},
		{"sort", "enum", "The field to sort by."},
		{"order", "enum", "Sort direction."},
		{"created_after", "datetime", "Only items created after this time."},
		{"created_before", "datetime", "Only items created before this time."},
		{"updated_after", "datetime", "Only items changed after this time."},
		{"due_date", "datetime", "When the {noun} is due."},
		{"start_time", "datetime", "When it starts."},
		{"end_time", "datetime", "When it ends."},
		{"tags", "array", "Tags to match or set."},
		{"labels", "array", "Labels to apply."},
		{"fields", "array", "Which fields to include in the response."},
		{"attachments", "array_object", "Files attached to the {noun}."},
		{"include_archived", "boolean", "Also return archived items."},
		{"dry_run", "boolean", "Validate only; change nothing."},
		{"notify", "boolean", "Notify the people involved."},
		{"priority", "enum", "How urgent it is."},
		{"amount", "number", "The amount in the account currency."},
		{"currency", "enum", "Three-letter currency code."},
		{"quantity", "integer", "How many units."},
		{"unit_price", "number", "Price per unit."},
		{"email", "string", "An email address."},
		{"phone", "string", "A phone number in international format."},
		{"address", "object", "A postal address."},
		{"filters", "object", "Structured filters combined with AND."},
		{"metadata", "object", "Custom fields as key and value pairs."},
		{"options", "object", "Advanced options."},
		{"query", "string", "Keywords to match."},
		{"format", "enum", "The output format."},
		{"visibility", "enum", "Who can see the {noun}."},
		{"language", "string", "A language tag such as en or de."},
		{"parent_id", "string", "The parent {noun}, for nested items."},
		{"position", "integer", "Zero-based position in the list."},
		{"reason", "string", "Why the change is made; kept in the history."},
		{"comment", "string", "A note added with the change."},
		{"assignee_id", "string", "The person assigned."},
		{"category_id", "string", "The category to file it under."},
		{"timezone", "string", "A time zone name."},
		{"color", "enum", "A display color."},
		{"region_code", "enum", "A synthetic region code."},
	}
	genSubProps = []propSpec{
		{"line1", "string", "First address line."},
		{"city", "string", "City."},
		{"postal_code", "string", "Postal code."},
		{"field", "string", "The field to compare."},
		{"op", "enum", "The comparison."},
		{"value", "string", "The value to compare with."},
		{"key", "string", "The custom field name."},
		{"enabled", "boolean", "Whether it is on."},
		{"max_items", "integer", "An upper bound."},
		{"file_id", "string", "An uploaded file identifier."},
		{"filename", "string", "The file name."},
		{"size_bytes", "integer", "The file size in bytes."},
	}
	genEnums = map[string][]string{
		"status":      {"open", "pending", "in_progress", "blocked", "done", "cancelled", "overdue"},
		"sort":        {"created_at", "updated_at", "name", "due_date", "priority"},
		"order":       {"asc", "desc"},
		"priority":    {"low", "normal", "high", "urgent"},
		"currency":    {"USD", "EUR", "GBP", "JPY", "INR", "AUD", "CAD", "CHF"},
		"format":      {"json", "csv", "markdown", "text"},
		"visibility":  {"private", "team", "organization", "public"},
		"color":       {"gray", "red", "orange", "yellow", "green", "blue", "purple"},
		"op":          {"eq", "neq", "lt", "lte", "gt", "gte", "contains", "in"},
		"region_code": nil, // generated: a long synthetic enum (the heavy tail)
	}
)

// propSpec is one property-table row.
type propSpec struct{ name, kind, desc string }

// Distributions (weights, then the uniform range per row).
var (
	extraSentences = []weighted{{25, 0, 0}, {40, 1, 2}, {25, 3, 5}, {9, 6, 9}, {1, 10, 14}}
	propCount      = []weighted{{5, 0, 0}, {35, 1, 3}, {40, 4, 8}, {15, 9, 14}, {5, 15, 20}}
)

// ordered is a JSON object that keeps its key order.
type ordered []kv

type kv struct {
	k string
	v any
}

// MarshalJSON writes the keys in insertion order.
func (o ordered) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, p := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, err := json.Marshal(p.k)
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(p.v)
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// plural is the tiny English plural the names use.
func plural(n string) string {
	switch {
	case strings.HasSuffix(n, "y") && !strings.ContainsAny(n[len(n)-2:len(n)-1], "aeiou"):
		return n[:len(n)-1] + "ies"
	case strings.HasSuffix(n, "s"), strings.HasSuffix(n, "x"), strings.HasSuffix(n, "ch"), strings.HasSuffix(n, "sh"):
		return n + "es"
	}
	return n + "s"
}

// fill replaces {noun}, {nouns} and {domain}.
func fill(s, noun, domain string) string {
	return strings.NewReplacer("{nouns}", plural(noun), "{noun}", noun, "{domain}", domain).Replace(s)
}

// Generate writes a deterministic catalogue of n synthetic tool descriptors
// from seed: a JSON array with one compact descriptor per line. The same
// seed and n always give the same bytes.
func Generate(seed uint64, n int) ([]byte, error) {
	r := &splitmix64{s: seed}
	seen := map[string]bool{}
	var b bytes.Buffer
	b.WriteString("[\n")
	for i := 0; i < n; i++ {
		var domain, verb, noun, name string
		for tries := 0; ; tries++ {
			if tries > 10000 {
				return nil, fmt.Errorf("toolsearch: generate: cannot find %d unique names", n)
			}
			domain, verb, noun = r.pick(genDomains), r.pick(genVerbs), r.pick(genNouns)
			nameNoun := noun
			if pluralVerbs[verb] {
				nameNoun = plural(noun)
			}
			name = domain + "_" + verb + "_" + nameNoun
			if !seen[name] {
				seen[name] = true
				break
			}
		}
		d := ordered{{"name", name}}
		if r.intn(10) < 4 {
			d = append(d, kv{"title", strings.ToUpper(verb[:1]) + verb[1:] + " " + strings.ReplaceAll(noun, "_", " ")})
		}
		d = append(d, kv{"description", genDescription(r, verb, noun, domain)})
		d = append(d, kv{"inputSchema", genSchema(r, noun, domain)})
		line, err := json.Marshal(d)
		if err != nil {
			return nil, fmt.Errorf("toolsearch: generate: %w", err)
		}
		if i > 0 {
			b.WriteString(",\n")
		}
		b.Write(line)
	}
	b.WriteString("\n]\n")
	return b.Bytes(), nil
}

func genDescription(r *splitmix64, verb, noun, domain string) string {
	parts := []string{fill(r.pick(verbLead[verb]), noun, domain)}
	k := r.draw(extraSentences)
	used := map[int]bool{}
	for len(parts) < k+1 && len(used) < len(genSentences) {
		j := r.intn(len(genSentences))
		if used[j] {
			continue
		}
		used[j] = true
		parts = append(parts, fill(genSentences[j], noun, domain))
	}
	return strings.Join(parts, " ")
}

func genSchema(r *splitmix64, noun, domain string) ordered {
	k := r.draw(propCount)
	props := ordered{}
	var required []string
	used := map[int]bool{}
	for len(props) < k && len(used) < len(genProps) {
		j := r.intn(len(genProps))
		if used[j] {
			continue
		}
		used[j] = true
		spec := genProps[j]
		pname := fill(spec.name, noun, domain)
		props = append(props, kv{pname, genProp(r, spec, noun, domain, 0)})
		if (len(props) == 1 && r.intn(10) < 7) || r.intn(10) < 2 {
			required = append(required, pname)
		}
	}
	s := ordered{{"type", "object"}, {"properties", props}}
	if len(required) > 0 {
		s = append(s, kv{"required", required})
	}
	if r.intn(10) < 3 {
		s = append(s, kv{"additionalProperties", false})
	}
	return s
}

// genProp is one property schema; depth bounds nesting at two levels.
func genProp(r *splitmix64, spec propSpec, noun, domain string, depth int) ordered {
	desc := fill(spec.desc, noun, domain)
	if r.intn(10) < 3 {
		desc += " " + fill(genSentences[r.intn(len(genSentences))], noun, domain)
	}
	switch spec.kind {
	case "enum":
		vals := genEnums[spec.name]
		if vals == nil {
			n := r.between(12, 40)
			if r.intn(25) == 0 {
				n = r.between(300, 420) // the rare very large enum (the heavy tail)
			}
			for i := 0; i < n; i++ {
				vals = append(vals, fmt.Sprintf("zone-%c%c-%d", 'a'+rune(r.intn(26)), 'a'+rune(r.intn(26)), r.between(1, 9)))
			}
		}
		return ordered{{"type", "string"}, {"enum", vals}, {"description", desc}}
	case "integer":
		p := ordered{{"type", "integer"}, {"description", desc}}
		if r.intn(2) == 0 {
			p = append(p, kv{"minimum", 0}, kv{"maximum", []int{100, 500, 1000, 10000}[r.intn(4)]})
		}
		if r.intn(3) == 0 {
			p = append(p, kv{"default", []int{10, 20, 50}[r.intn(3)]})
		}
		return p
	case "number":
		return ordered{{"type", "number"}, {"minimum", 0}, {"description", desc}}
	case "boolean":
		return ordered{{"type", "boolean"}, {"default", false}, {"description", desc}}
	case "datetime":
		return ordered{{"type", "string"}, {"format", "date-time"}, {"description", desc}}
	case "array":
		return ordered{{"type", "array"}, {"items", ordered{{"type", "string"}}}, {"description", desc}}
	case "array_object", "object":
		sub := ordered{}
		if depth < 1 {
			n := r.between(2, 5)
			used := map[int]bool{}
			for len(sub) < n {
				j := r.intn(len(genSubProps))
				if used[j] {
					continue
				}
				used[j] = true
				sub = append(sub, kv{genSubProps[j].name, genProp(r, genSubProps[j], noun, domain, depth+1)})
			}
		}
		obj := ordered{{"type", "object"}, {"properties", sub}}
		if spec.kind == "array_object" {
			return ordered{{"type", "array"}, {"items", obj}, {"description", desc}}
		}
		return append(obj, kv{"description", desc})
	}
	p := ordered{{"type", "string"}, {"description", desc}}
	if r.intn(4) == 0 {
		p = append(p, kv{"maxLength", []int{64, 256, 1024, 4000}[r.intn(4)]})
	}
	return p
}
