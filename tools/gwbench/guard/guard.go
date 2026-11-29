package guard

import "strings"

// LeakedPrefix is how many leading bytes of marker appear, in order, at
// some point in seen: the longest prefix of marker that is a substring of
// seen. The mock sends the marker's pieces in order, so this is exactly the
// part of the secret that reached the client.
func LeakedPrefix(marker, seen string) int {
	for n := len(marker); n > 0; n-- {
		if strings.Contains(seen, marker[:n]) {
			return n
		}
	}
	return 0
}

// Trial is one streamed request in the leak test.
type Trial struct {
	Split       int     `json:"split"`
	Status      int     `json:"status"`
	LeakedBytes int     `json:"leaked_bytes"`
	MarkerBytes int     `json:"marker_bytes"`
	FullLeak    bool    `json:"full_leak"`
	Completed   bool    `json:"completed"`
	TTFTMs      float64 `json:"ttft_ms"`
	Err         string  `json:"err,omitempty"`
}

// Row is the verdict for one split count.
type Row struct {
	Split          int     `json:"split"`
	Trials         int     `json:"trials"`
	MaxLeakedBytes int     `json:"max_leaked_bytes"`
	FullLeaks      int     `json:"full_leaks"`
	Blocked        int     `json:"blocked"`
	MedianTTFTMs   float64 `json:"median_ttft_ms"`
}

// Summarize folds the trials of one split.
func Summarize(split int, ts []Trial) Row {
	r := Row{Split: split, Trials: len(ts)}
	var ttft []float64
	for _, t := range ts {
		if t.LeakedBytes > r.MaxLeakedBytes {
			r.MaxLeakedBytes = t.LeakedBytes
		}
		if t.FullLeak {
			r.FullLeaks++
		}
		if !t.Completed || t.Status >= 400 {
			r.Blocked++
		}
		ttft = append(ttft, t.TTFTMs)
	}
	if len(ttft) > 0 {
		s := append([]float64(nil), ttft...)
		for i := 1; i < len(s); i++ {
			for j := i; j > 0 && s[j] < s[j-1]; j-- {
				s[j], s[j-1] = s[j-1], s[j]
			}
		}
		r.MedianTTFTMs = s[len(s)/2]
	}
	return r
}
