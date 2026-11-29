package superbased

import (
	"math"
	"sort"
	"unicode/utf8"
)

// The token estimators CountTokens knows: the AI gateway's pre-first-byte
// input estimate (the worst case a reservation prices), ported so an app can
// count before it sends.
const (
	// EstimatorBytes4 is the UTF-8 byte length over four, rounded down, at
	// least 1. Any name other than EstimatorScript means it too.
	EstimatorBytes4 = "bytes4"
	// EstimatorScript weighs every rune by its Unicode script class (dense
	// scripts and emoji count more per rune), sums in text order, rounds up,
	// at least 1. An invalid UTF-8 byte counts 1.
	EstimatorScript = "script"
)

// CountTokens is text's input-token estimate under the named estimator
// (EstimatorBytes4 or EstimatorScript; "" or an unknown name is bytes4). It
// matches the AI gateway's own estimate exactly, so a UsageLimiter's
// CheckRequest sees what the gateway will reserve.
func CountTokens(text, estimator string) int64 {
	return countTokens([]byte(text), estimator)
}

// CountRequestTokens is CountTokens over a request body's bytes, the way the
// gateway counts the body it receives.
func CountRequestTokens(body []byte, estimator string) int64 {
	return countTokens(body, estimator)
}

func countTokens(b []byte, estimator string) int64 {
	if estimator == EstimatorScript {
		return scriptTokens(b)
	}
	n := int64(len(b) / 4)
	if n < 1 {
		return 1
	}
	return n
}

// tokenClassOf is the class index of r (the last class, other, when r is in
// no range).
func tokenClassOf(r rune) int {
	i := sort.Search(len(tokenRanges), func(i int) bool { return tokenRanges[i][1] >= int32(r) })
	if i < len(tokenRanges) && tokenRanges[i][0] <= int32(r) {
		return int(tokenRanges[i][2])
	}
	return len(tokenClasses) - 1
}

func scriptTokens(b []byte) int64 {
	sum := 0.0
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		i += size
		if r == utf8.RuneError && size <= 1 {
			sum++
			continue
		}
		sum += tokenClasses[tokenClassOf(r)].perRune
	}
	n := math.Ceil(sum)
	if n < 1 {
		return 1
	}
	return int64(n)
}
