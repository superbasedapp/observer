package sandhold

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The SandHold Wire list and stream answers (testdata/contract/wire/vectors
// wire-list.json and wire-stream.json, byte-identical copies of SandHold's):
// this repo's reader parses the JSON pages and the server-sent events the
// node sends, and every event in them verifies against the vectors' key.
func TestWireListStreamVectors(t *testing.T) {
	var list struct {
		PublicKey, KeyID string
		Answers          []struct {
			Path string
			Body json.RawMessage
		}
	}
	readVector(t, "wire-list.json", &list)
	pub := wireKey(t, list.PublicKey, list.KeyID)
	for _, a := range list.Answers {
		var page struct {
			Events []json.RawMessage `json:"events"`
			Next   int64             `json:"next"`
			Kid    string            `json:"kid"`
		}
		if err := json.Unmarshal(a.Body, &page); err != nil || page.Kid != list.KeyID || len(page.Events) == 0 || page.Next == 0 {
			t.Fatalf("%s: %v %+v", a.Path, err, page)
		}
		for _, e := range page.Events {
			verifyWireEvent(t, pub, e)
		}
	}
	var st struct {
		LastEventID, ContentType, Body string
	}
	readVector(t, "wire-stream.json", &st)
	if !strings.HasPrefix(st.ContentType, "text/event-stream") {
		t.Fatalf("content type %q", st.ContentType)
	}
	after, _ := strconv.ParseInt(st.LastEventID, 10, 64)
	sc := bufio.NewScanner(strings.NewReader(st.Body))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var id int64
	var typ string
	live, events := false, 0
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == ": live":
			live = true
		case strings.HasPrefix(line, "id: "):
			id, _ = strconv.ParseInt(strings.TrimPrefix(line, "id: "), 10, 64)
		case strings.HasPrefix(line, "event: "):
			typ = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			m := verifyWireEvent(t, pub, json.RawMessage(strings.TrimPrefix(line, "data: ")))
			if m["type"] != typ || id <= after {
				t.Fatalf("frame id %d event %s carries %v (after %d)", id, typ, m["type"], after)
			}
			after = id
			events++
		}
	}
	if !live || events < 2 {
		t.Fatalf("stream: live mark %v, %d events", live, events)
	}
}

func readVector(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/contract/wire/vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func wireKey(t *testing.T, enc, kid string) ed25519.PublicKey {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "ed25519:"))
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:])[:16] != kid {
		t.Fatalf("key id %s", kid)
	}
	return ed25519.PublicKey(raw)
}

// verifyWireEvent checks an event's hash and signature over its canonical
// bytes (sorted keys, no spaces, without hash, sig, cursor and erased).
func verifyWireEvent(t *testing.T, pub ed25519.PublicKey, raw json.RawMessage) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	hash, _ := m["hash"].(string)
	sig, _ := m["sig"].(string)
	c := map[string]any{}
	for k, v := range m {
		if k != "hash" && k != "sig" && k != "cursor" && k != "erased" {
			c[k] = v
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(c)
	can := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(can)
	if "sha256:"+hex.EncodeToString(sum[:]) != hash {
		t.Fatalf("hash of %v seq %v", m["sandbox"], m["seq"])
	}
	s, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(sig, "ed25519:"))
	if !ed25519.Verify(pub, can, s) {
		t.Fatalf("signature of %v seq %v", m["sandbox"], m["seq"])
	}
	return m
}
