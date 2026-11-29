package local

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestFrameRoundTrip: a body written is the body read, with a 4-byte
// big-endian length prefix.
func TestFrameRoundTrip(t *testing.T) {
	for _, body := range [][]byte{[]byte(`{"id":1}`), {}, bytes.Repeat([]byte("a"), MaxFrameBytes)} {
		var buf bytes.Buffer
		if err := writeFrame(&buf, body); err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint32(buf.Bytes()[:4]); int(got) != len(body) {
			t.Fatalf("prefix = %d, want %d", got, len(body))
		}
		got, err := readFrame(&buf, MaxFrameBytes)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("readFrame = (%d bytes, %v)", len(got), err)
		}
	}
}

// TestFrameCaps: one case per refusal of the codec.
func TestFrameCaps(t *testing.T) {
	prefix := func(n uint32, body string) io.Reader {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], n)
		return io.MultiReader(bytes.NewReader(hdr[:]), strings.NewReader(body))
	}
	cases := []struct {
		name string
		r    io.Reader
		want error
	}{
		{"an oversize length prefix is refused before any body byte", prefix(MaxFrameBytes+1, "x"), ErrFrameTooLarge},
		{"the largest prefix is refused", prefix(0xFFFFFFFF, ""), ErrFrameTooLarge},
		{"a short body", prefix(10, "abc"), io.ErrUnexpectedEOF},
		{"a short prefix", bytes.NewReader([]byte{0, 0}), io.ErrUnexpectedEOF},
		{"an empty stream", bytes.NewReader(nil), io.EOF},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readFrame(tc.r, MaxFrameBytes); !errors.Is(err, tc.want) {
				t.Fatalf("readFrame err = %v, want %v", err, tc.want)
			}
		})
	}
	if err := writeFrame(io.Discard, make([]byte, MaxFrameBytes+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("writeFrame over the cap = %v", err)
	}
}

// TestFrameAnswerEncoding: a result, an error, an empty result and an
// answer over the cap.
func TestFrameAnswerEncoding(t *testing.T) {
	cases := []struct {
		name string
		a    toolAnswer
		want string
	}{
		{"a result", toolAnswer{ID: 3, Result: json.RawMessage(`{"x":1}`)}, `{"id":3,"result":{"x":1}}`},
		{"an error", toolAnswer{ID: 4, ErrorCode: "denied", Error: "no"}, `{"id":4,"error_code":"denied","error":"no"}`},
		{"no result is null", toolAnswer{ID: 5}, `{"id":5,"result":null}`},
	}
	for _, tc := range cases {
		if got := string(encodeAnswer(tc.a)); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	big := toolAnswer{ID: 6, Result: json.RawMessage(`"` + strings.Repeat("a", MaxFrameBytes) + `"`)}
	var got toolAnswer
	if err := json.Unmarshal(encodeAnswer(big), &got); err != nil || got.ErrorCode != codeResultTooLarge || got.ID != 6 {
		t.Fatalf("an oversize answer = %+v (%v)", got, err)
	}
}

// TestFrameRequestDecoding: a request body decodes; a body that is not a
// JSON object is an error.
func TestFrameRequestDecoding(t *testing.T) {
	rq, err := decodeRequest([]byte(`{"key":"k","id":2,"op":"call","name":"t","args":{"a":1}}`))
	if err != nil || rq.Key != "k" || rq.ID != 2 || rq.Op != opCall || rq.Name != "t" || string(rq.Args) != `{"a":1}` {
		t.Fatalf("decodeRequest = (%+v, %v)", rq, err)
	}
	for _, bad := range []string{``, `[`, `"x"`, `{"id":"two"}`} {
		if _, err := decodeRequest([]byte(bad)); err == nil {
			t.Errorf("decodeRequest(%q) succeeded", bad)
		}
	}
	for k, want := range map[int]int{0: defaultSearchK, -3: defaultSearchK, 7: 7, 99: maxSearchK} {
		if got := searchK(k); got != want {
			t.Errorf("searchK(%d) = %d, want %d", k, got, want)
		}
	}
}
