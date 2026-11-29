package mcpaccess

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
)

// ArgOp is an argument predicate's operator (gap row C2): the closed
// vocabulary of tests a grant can put on one argument of the call it
// matches. The PDP walks a grant's predicates AFTER the grant matches and
// BEFORE the effect is chosen: an allow / ask / judge grant whose predicates
// do not all hold is a deny ("args predicate: ...").
type ArgOp string

// Argument predicate operators.
const (
	// ArgEquals: the value at Path is JSON-equal to Value (numbers compare
	// numerically, strings byte for byte, objects and arrays canonically).
	ArgEquals ArgOp = "eq"
	// ArgIn: the value at Path is JSON-equal to one of Values.
	ArgIn ArgOp = "in"
	// ArgPrefix: the value at Path is a string starting with Prefix.
	ArgPrefix ArgOp = "prefix"
	// ArgRegex: the value at Path is a string the whole of which Pattern
	// matches (anchored), under the AI gateway alias linter's safety rules.
	ArgRegex ArgOp = "regex"
	// ArgRange: the value at Path is a number in [Min, Max] (either bound
	// may be absent, not both).
	ArgRange ArgOp = "range"
	// ArgSize: the value at Path has a size in [Min, Max]: a string's byte
	// length, an array's element count, an object's key count.
	ArgSize ArgOp = "size"
)

// ArgOps is the closed, ordered operator vocabulary.
var ArgOps = []ArgOp{ArgEquals, ArgIn, ArgPrefix, ArgRegex, ArgRange, ArgSize}

// Argument predicate bounds. The regex limits are the AI gateway alias
// table's (internal/aigateway/gwroute: MaxPatternLen, MaxAlternation,
// MaxRepeatCount, ledger GWROUTE-2), restated here because Agent Access
// must not link the AI gateway component; TestArgPatternLimits pins the
// values (a request to hoist LintPattern into one shared pure package is in
// the W2-MCPARGS handback).
const (
	MaxArgPredicates     = 32
	MaxArgPathLen        = 256
	MaxArgPathSegments   = 16
	MaxArgInValues       = 64
	MaxArgValueBytes     = 1024
	MaxArgPatternLen     = 256
	MaxArgAlternation    = 32
	MaxArgRepeatCount    = 100
	MaxArgPrefixBytes    = 1024
	maxArgArgumentsBytes = 1 << 20
)

// ArgPredicate is one test over the call's arguments (mcp_grant.
// conditions_json "args"). Path addresses a value inside params.arguments:
// dot-separated object keys and array indexes ("repo.owner", "files.0").
// A path the arguments do not carry makes the predicate FALSE, never an
// error that allows (TestMissingArgumentIsFalse).
type ArgPredicate struct {
	Path    string            `json:"path"`
	Op      ArgOp             `json:"op"`
	Value   json.RawMessage   `json:"value,omitempty"`
	Values  []json.RawMessage `json:"values,omitempty"`
	Prefix  string            `json:"prefix,omitempty"`
	Pattern string            `json:"pattern,omitempty"`
	Min     *float64          `json:"min,omitempty"`
	Max     *float64          `json:"max,omitempty"`
}

// argOpRule is one row of the operator table: how a predicate of the op is
// validated (lint) and evaluated against the value found at its path.
type argOpRule struct {
	op       ArgOp
	validate func(p ArgPredicate) error
	hold     func(p ArgPredicate, v json.RawMessage) (bool, string)
}

var argOpTable = []argOpRule{
	{op: ArgEquals, validate: validateEquals, hold: holdEquals},
	{op: ArgIn, validate: validateIn, hold: holdIn},
	{op: ArgPrefix, validate: validatePrefix, hold: holdPrefix},
	{op: ArgRegex, validate: validateRegex, hold: holdRegex},
	{op: ArgRange, validate: validateBounds, hold: holdRange},
	{op: ArgSize, validate: validateSizeBounds, hold: holdSize},
}

func argRule(op ArgOp) (argOpRule, bool) {
	for _, r := range argOpTable {
		if r.op == op {
			return r, true
		}
	}
	return argOpRule{}, false
}

// ValidateArgPredicate reports why p cannot be compiled ("" = valid). It is
// the lint row CodeInvalidArgPredicate.
func ValidateArgPredicate(p ArgPredicate) error {
	if _, err := splitArgPath(p.Path); err != nil {
		return err
	}
	r, ok := argRule(p.Op)
	if !ok {
		return fmt.Errorf("unknown op %q", p.Op)
	}
	return r.validate(p)
}

// ArgsHold evaluates every predicate (AND) over arguments (the raw
// params.arguments object). It returns false with the first failing
// predicate's reason; an invalid predicate, an unparseable or oversize
// arguments object, or a missing path are all false.
func ArgsHold(preds []ArgPredicate, arguments json.RawMessage) (bool, string) {
	if len(preds) == 0 {
		return true, ""
	}
	if len(arguments) > maxArgArgumentsBytes {
		return false, "arguments are larger than the predicate bound"
	}
	for i, p := range preds {
		if err := ValidateArgPredicate(p); err != nil {
			return false, fmt.Sprintf("predicate %d is invalid: %v", i, err)
		}
		v, found := lookupArg(arguments, p.Path)
		if !found {
			return false, fmt.Sprintf("%s %s: argument absent", p.Path, p.Op)
		}
		r, _ := argRule(p.Op)
		if ok, why := r.hold(p, v); !ok {
			return false, fmt.Sprintf("%s %s: %s", p.Path, p.Op, why)
		}
	}
	return true, ""
}

func splitArgPath(path string) ([]string, error) {
	if path == "" {
		return nil, fmt.Errorf("path is empty")
	}
	if len(path) > MaxArgPathLen {
		return nil, fmt.Errorf("path is longer than %d bytes", MaxArgPathLen)
	}
	segs := strings.Split(path, ".")
	if len(segs) > MaxArgPathSegments {
		return nil, fmt.Errorf("path has more than %d segments", MaxArgPathSegments)
	}
	for _, s := range segs {
		if s == "" {
			return nil, fmt.Errorf("path %q has an empty segment", path)
		}
	}
	return segs, nil
}

// lookupArg walks path through raw. An object segment is a key; an array
// segment is a decimal index. Anything else (a scalar in the middle, an
// index out of range, a malformed document) is "not found".
func lookupArg(raw json.RawMessage, path string) (json.RawMessage, bool) {
	segs, err := splitArgPath(path)
	if err != nil {
		return nil, false
	}
	cur := bytes.TrimSpace(raw)
	for _, s := range segs {
		if len(cur) == 0 {
			return nil, false
		}
		switch cur[0] {
		case '{':
			var obj map[string]json.RawMessage
			if json.Unmarshal(cur, &obj) != nil {
				return nil, false
			}
			next, ok := obj[s]
			if !ok {
				return nil, false
			}
			cur = bytes.TrimSpace(next)
		case '[':
			idx, err := strconv.Atoi(s)
			if err != nil || idx < 0 || strconv.Itoa(idx) != s {
				return nil, false
			}
			var arr []json.RawMessage
			if json.Unmarshal(cur, &arr) != nil || idx >= len(arr) {
				return nil, false
			}
			cur = bytes.TrimSpace(arr[idx])
		default:
			return nil, false
		}
	}
	if len(cur) == 0 || !json.Valid(cur) {
		return nil, false
	}
	return cur, true
}

// canonicalArg decodes v and re-encodes it so equal JSON values compare
// equal: object keys sorted (encoding/json sorts map keys), numbers as
// their float64 value, no insignificant space.
func canonicalArg(v json.RawMessage) (string, bool) {
	var x any
	if err := json.Unmarshal(v, &x); err != nil {
		return "", false
	}
	b, err := json.Marshal(x)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func validLiteral(v json.RawMessage) error {
	if len(v) == 0 {
		return fmt.Errorf("value is required")
	}
	if len(v) > MaxArgValueBytes {
		return fmt.Errorf("value is longer than %d bytes", MaxArgValueBytes)
	}
	if _, ok := canonicalArg(v); !ok {
		return fmt.Errorf("value is not JSON")
	}
	return nil
}

func validateEquals(p ArgPredicate) error { return validLiteral(p.Value) }

func holdEquals(p ArgPredicate, v json.RawMessage) (bool, string) {
	want, _ := canonicalArg(p.Value)
	got, ok := canonicalArg(v)
	if ok && got == want {
		return true, ""
	}
	return false, "value differs"
}

func validateIn(p ArgPredicate) error {
	if len(p.Values) == 0 {
		return fmt.Errorf("values are required")
	}
	if len(p.Values) > MaxArgInValues {
		return fmt.Errorf("more than %d values", MaxArgInValues)
	}
	for _, v := range p.Values {
		if err := validLiteral(v); err != nil {
			return err
		}
	}
	return nil
}

func holdIn(p ArgPredicate, v json.RawMessage) (bool, string) {
	got, ok := canonicalArg(v)
	if ok {
		for _, w := range p.Values {
			if c, _ := canonicalArg(w); c == got {
				return true, ""
			}
		}
	}
	return false, "value is not in the set"
}

func argString(v json.RawMessage) (string, bool) {
	var s string
	if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}

func validatePrefix(p ArgPredicate) error {
	if p.Prefix == "" {
		return fmt.Errorf("prefix is required")
	}
	if len(p.Prefix) > MaxArgPrefixBytes {
		return fmt.Errorf("prefix is longer than %d bytes", MaxArgPrefixBytes)
	}
	return nil
}

func holdPrefix(p ArgPredicate, v json.RawMessage) (bool, string) {
	s, ok := argString(v)
	if !ok {
		return false, "value is not a string"
	}
	if strings.HasPrefix(s, p.Prefix) {
		return true, ""
	}
	return false, "value does not start with the prefix"
}

// LintArgPattern applies the AI gateway alias linter's safety rules to an
// argument regex: not empty, at most MaxArgPatternLen bytes, at most
// MaxArgAlternation alternatives, no counted repeat above MaxArgRepeatCount,
// and no unbounded repeat nested inside a repeat ("(a+)+").
func LintArgPattern(p string) error {
	if p == "" {
		return fmt.Errorf("pattern is empty")
	}
	if len(p) > MaxArgPatternLen {
		return fmt.Errorf("pattern is longer than %d characters", MaxArgPatternLen)
	}
	if strings.Count(p, "|") >= MaxArgAlternation {
		return fmt.Errorf("a pattern has at most %d alternatives", MaxArgAlternation)
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return fmt.Errorf("pattern does not compile: %w", err)
	}
	if err := lintArgNode(re); err != nil {
		return err
	}
	if _, err := regexp.Compile(anchorArg(p)); err != nil {
		return fmt.Errorf("pattern does not compile: %w", err)
	}
	return nil
}

func lintArgNode(re *syntax.Regexp) error {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		if re.Op == syntax.OpRepeat && (re.Max > MaxArgRepeatCount || re.Min > MaxArgRepeatCount) {
			return fmt.Errorf("a counted repeat is above %d", MaxArgRepeatCount)
		}
		repeats := re.Op == syntax.OpStar || re.Op == syntax.OpPlus ||
			(re.Op == syntax.OpRepeat && (re.Max == -1 || re.Max > 1))
		if repeats && argUnbounded(re.Sub[0]) {
			return fmt.Errorf("nested quantifiers (an unbounded repeat inside a repeat) are not allowed")
		}
	case syntax.OpAlternate:
		if len(re.Sub) > MaxArgAlternation {
			return fmt.Errorf("an alternation has more than %d branches", MaxArgAlternation)
		}
	}
	for _, sub := range re.Sub {
		if err := lintArgNode(sub); err != nil {
			return err
		}
	}
	return nil
}

func argUnbounded(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus:
		return true
	case syntax.OpRepeat:
		if re.Max == -1 {
			return true
		}
	}
	for _, sub := range re.Sub {
		if argUnbounded(sub) {
			return true
		}
	}
	return false
}

func anchorArg(p string) string { return "^(?:" + p + ")$" }

func validateRegex(p ArgPredicate) error { return LintArgPattern(p.Pattern) }

func holdRegex(p ArgPredicate, v json.RawMessage) (bool, string) {
	s, ok := argString(v)
	if !ok {
		return false, "value is not a string"
	}
	re, err := regexp.Compile(anchorArg(p.Pattern))
	if err != nil {
		return false, "pattern does not compile"
	}
	if re.MatchString(s) {
		return true, ""
	}
	return false, "value does not match the pattern"
}

func validateBounds(p ArgPredicate) error {
	if p.Min == nil && p.Max == nil {
		return fmt.Errorf("min or max is required")
	}
	for _, b := range []*float64{p.Min, p.Max} {
		if b != nil && (math.IsNaN(*b) || math.IsInf(*b, 0)) {
			return fmt.Errorf("a bound is not a finite number")
		}
	}
	if p.Min != nil && p.Max != nil && *p.Min > *p.Max {
		return fmt.Errorf("min is above max")
	}
	return nil
}

func validateSizeBounds(p ArgPredicate) error {
	if err := validateBounds(p); err != nil {
		return err
	}
	if (p.Min != nil && *p.Min < 0) || (p.Max != nil && *p.Max < 0) {
		return fmt.Errorf("a size bound is negative")
	}
	return nil
}

func inBounds(p ArgPredicate, x float64) (bool, string) {
	if p.Min != nil && x < *p.Min {
		return false, "below min"
	}
	if p.Max != nil && x > *p.Max {
		return false, "above max"
	}
	return true, ""
}

func holdRange(p ArgPredicate, v json.RawMessage) (bool, string) {
	if len(v) == 0 || !(v[0] == '-' || (v[0] >= '0' && v[0] <= '9')) {
		return false, "value is not a number"
	}
	var x float64
	if err := json.Unmarshal(v, &x); err != nil {
		return false, "value is not a number"
	}
	return inBounds(p, x)
}

func holdSize(p ArgPredicate, v json.RawMessage) (bool, string) {
	var n int
	switch v[0] {
	case '"':
		s, ok := argString(v)
		if !ok {
			return false, "value is not readable"
		}
		n = len(s)
	case '[':
		var arr []json.RawMessage
		if json.Unmarshal(v, &arr) != nil {
			return false, "value is not readable"
		}
		n = len(arr)
	case '{':
		var obj map[string]json.RawMessage
		if json.Unmarshal(v, &obj) != nil {
			return false, "value is not readable"
		}
		n = len(obj)
	default:
		return false, "value has no size (not a string, array or object)"
	}
	return inBounds(p, float64(n))
}
