package shiptoken

import (
	"reflect"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// refs.go: which sessions a cloud capture batch's rows belong to (lane
// CCP-INT, finding C2). A claimed batch's child rows count toward the claimed
// member's budget (operator ruling L-435), so every one of them must belong
// to a session the claim may write: one carried in the same batch, or one an
// earlier claimed batch of the same member already landed. The route reads
// the stored sessions; this file only lists what the batch names.

// BatchRefs is what a batch's admitted families name.
type BatchRefs struct {
	// Sessions are the ids of the batch's own session rows, sorted.
	Sessions []string
	// Children counts the child rows per session id they name (every
	// admitted family but sessions).
	Children map[string]int
	// Sessionless counts rows that name no session (a session row with no
	// id, a child row with an empty session_id, or a family whose row has
	// no session_id field).
	Sessionless int
}

// Referenced returns every session id the batch names (its own rows and
// its children's), sorted and unique.
func (b BatchRefs) Referenced() []string {
	seen := map[string]bool{}
	for _, s := range b.Sessions {
		seen[s] = true
	}
	for s := range b.Children {
		seen[s] = true
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Foreign returns the session ids child rows name that are not among the
// batch's own session rows, sorted.
func (b BatchRefs) Foreign() []string {
	own := map[string]bool{}
	for _, s := range b.Sessions {
		own[s] = true
	}
	var out []string
	for s := range b.Children {
		if !own[s] {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// RefsOf lists the sessions env's admitted families name. It reads only the
// admitted families (Admit drops the rest first).
func RefsOf(env orgcontract.PushEnvelope) BatchRefs {
	out := BatchRefs{Children: map[string]int{}}
	own := map[string]bool{}
	for _, s := range env.Sessions {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			out.Sessionless++
			continue
		}
		if !own[id] {
			own[id] = true
			out.Sessions = append(out.Sessions, id)
		}
	}
	sort.Strings(out.Sessions)
	v := reflect.ValueOf(env)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		name := jsonName(t.Field(i))
		if !admittedFamilies[name] || name == "sessions" {
			continue
		}
		fam := v.Field(i)
		if fam.Kind() != reflect.Slice {
			continue
		}
		for j := 0; j < fam.Len(); j++ {
			sid, ok := rowSessionID(fam.Index(j))
			if !ok || sid == "" {
				out.Sessionless++
				continue
			}
			out.Children[sid]++
		}
	}
	return out
}

// rowSessionID reads a row's session_id field; ok is false when the row has
// none.
func rowSessionID(row reflect.Value) (string, bool) {
	for row.Kind() == reflect.Pointer {
		if row.IsNil() {
			return "", false
		}
		row = row.Elem()
	}
	if row.Kind() != reflect.Struct {
		return "", false
	}
	rt := row.Type()
	for k := 0; k < rt.NumField(); k++ {
		if jsonName(rt.Field(k)) == "session_id" && row.Field(k).Kind() == reflect.String {
			return strings.TrimSpace(row.Field(k).String()), true
		}
	}
	return "", false
}
