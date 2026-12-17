package secliveness

import (
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secdetect"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// Target is the stored secret finding to find again: the project it is
// under, its rule ("secret.<type>") and its value-free key.
type Target struct {
	RootHash string
	Rule     string
	LocalKey string
}

// Type is the detector type of the target's rule ("" when the rule is not a
// secret rule).
func (t Target) Type() string {
	typ, ok := strings.CutPrefix(t.Rule, secdetect.SecretRulePrefix)
	if !ok {
		return ""
	}
	return typ
}

// Found is a value found again, and the issuer row that checks it.
type Found struct {
	Issuer Issuer
	Cred   Credential
}

// Find looks for the target's value in one file's text with the same
// detectors and identity the finding was stored with: a hit is the target
// when the key recomputed from its identity is the finding's key. identify
// is the node's secret identity under its finding key
// (secfinding.SecretIdentity's value). For an AWS finding the other half of
// the pair is taken from the same file, the nearest one by line. A reason
// other than "" means nothing is to be sent.
func Find(text, path string, t Target, identify func(typ, value string) string) (Found, Reason) {
	typ := t.Type()
	if typ == "" || !Checkable(typ) {
		return Found{}, ReasonNotCheckable
	}
	if identify == nil {
		return Found{}, ReasonFileUnreadable
	}
	wanted := map[string]bool{typ: true, TypeAWSKeyID: true, TypeAWSSecret: true}
	values := map[string]string{}
	scanner := secdetect.Scanner{Identify: func(ty, v string) string {
		id := identify(ty, v)
		if id != "" && wanted[ty] {
			values[ty+"\x00"+id] = v
		}
		return id
	}}
	res := scanner.Scan(text, path, secdetect.Limits{})
	var target *secdetect.Hit
	for i, h := range res.Hits {
		if h.Type != typ || h.Identity == "" {
			continue
		}
		key := secfinding.LocalKey(t.RootHash, t.Rule, secfinding.MatchIdentity{Kind: secfinding.MatchSecret, Value: h.Identity})
		if key == t.LocalKey {
			target = &res.Hits[i]
			break
		}
	}
	if target == nil {
		return Found{}, ReasonGone
	}
	value := values[typ+"\x00"+target.Identity]
	if value == "" {
		return Found{}, ReasonGone
	}
	iss, own, ok := forValue(typ, value)
	if !ok {
		return Found{}, ReasonNotCheckable
	}
	cred := Credential{Type: own, Value: value}
	if iss.Pair {
		other := TypeAWSKeyID
		if typ == TypeAWSKeyID {
			other = TypeAWSSecret
		}
		pair := nearest(res.Hits, other, target.Line)
		if pair == nil {
			return Found{}, ReasonPairMissing
		}
		pv := values[other+"\x00"+pair.Identity]
		if pv == "" {
			return Found{}, ReasonPairMissing
		}
		if typ == TypeAWSKeyID {
			cred.Secret = pv
		} else {
			cred.Value, cred.Secret = pv, value
		}
		if !iss.shape(TypeAWSKeyID, cred.Value) || !iss.shape(TypeAWSSecret, cred.Secret) {
			return Found{}, ReasonNotCheckable
		}
	}
	return Found{Issuer: iss, Cred: cred}, ""
}

// nearest is the hit of type typ closest to line, the earlier one on a tie.
func nearest(hits []secdetect.Hit, typ string, line int) *secdetect.Hit {
	var best *secdetect.Hit
	bestD := 0
	for i, h := range hits {
		if h.Type != typ || h.Identity == "" {
			continue
		}
		d := h.Line - line
		if d < 0 {
			d = -d
		}
		if best == nil || d < bestD || (d == bestD && h.Line < best.Line) {
			best, bestD = &hits[i], d
		}
	}
	return best
}
