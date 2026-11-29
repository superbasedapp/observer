package redactbody

import (
	"encoding/json"
	"errors"
)

// leaf is one JSON string VALUE of the body (never an object key): its
// token's byte range, quotes included, and its decoded value.
type leaf struct {
	start, end int
	value      string
}

// errInvalidJSON is a body that is not one JSON document.
var errInvalidJSON = errors.New("the body is not valid JSON")

// stringLeaves lists the body's string values in document order. A string
// token is a key when the next non-space byte after it is ':'.
func stringLeaves(body []byte) ([]leaf, error) {
	if !json.Valid(body) {
		return nil, errInvalidJSON
	}
	var out []leaf
	for i := 0; i < len(body); {
		if body[i] != '"' {
			i++
			continue
		}
		j := i + 1
		for j < len(body) && body[j] != '"' {
			if body[j] == '\\' {
				j++
			}
			j++
		}
		end := j + 1
		k := end
		for k < len(body) && isJSONSpace(body[k]) {
			k++
		}
		if k < len(body) && body[k] == ':' {
			i = end
			continue
		}
		var s string
		if err := json.Unmarshal(body[i:end], &s); err != nil {
			return nil, err
		}
		out = append(out, leaf{start: i, end: end, value: s})
		i = end
	}
	return out, nil
}

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// alignForward finds the earliest unclaimed string values (ascending) whose
// values joined by "\n" are exactly text; nil when there are none or the
// step budget runs out.
func alignForward(text string, idx map[string][]int, claimed map[int]bool, steps *int) []int {
	var rec func(pos, minLeaf int) []int
	rec = func(pos, minLeaf int) []int {
		for k := pos; k <= len(text); k++ {
			if k < len(text) && text[k] != '\n' {
				continue
			}
			piece := text[pos:k]
			if piece == "" {
				continue
			}
			for _, j := range idx[piece] {
				if *steps <= 0 {
					return nil
				}
				*steps--
				if j < minLeaf || claimed[j] {
					continue
				}
				if k == len(text) {
					return []int{j}
				}
				// A later value for this piece only narrows the rest.
				if rest := rec(k+1, j+1); rest != nil {
					return append([]int{j}, rest...)
				}
				break
			}
		}
		return nil
	}
	return rec(0, 0)
}

// alignBackward is alignForward taking the latest values (descending from
// the end of text).
func alignBackward(text string, idx map[string][]int, claimed map[int]bool, steps *int) []int {
	var rec func(end, maxLeaf int) []int
	rec = func(end, maxLeaf int) []int {
		for k := end; k >= 0; k-- {
			if k > 0 && text[k-1] != '\n' {
				continue
			}
			piece := text[k:end]
			if piece == "" {
				continue
			}
			cands := idx[piece]
			for c := len(cands) - 1; c >= 0; c-- {
				j := cands[c]
				if *steps <= 0 {
					return nil
				}
				*steps--
				if j >= maxLeaf || claimed[j] {
					continue
				}
				if k == 0 {
					return []int{j}
				}
				// An earlier value for this piece only narrows the rest.
				if rest := rec(k-1, j); rest != nil {
					return append(rest, j)
				}
				break
			}
		}
		return nil
	}
	return rec(len(text), int(^uint(0)>>1))
}
