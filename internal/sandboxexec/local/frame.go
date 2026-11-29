package local

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxFrameBytes caps one frame's JSON body, in both directions.
const MaxFrameBytes = 1 << 20

// frameHeaderBytes is the length prefix: a 4-byte big-endian body length.
const frameHeaderBytes = 4

// ErrFrameTooLarge is a frame whose length prefix (or body) is over the cap.
var ErrFrameTooLarge = errors.New("local: frame over the 1 MiB cap")

// The request operations.
const (
	opCall   = "call"
	opSearch = "search"
)

// The channel's own error codes (a tool's codes come from the Tools
// callback).
const (
	codeUnknownOp      = "unknown_op"
	codeBadRequest     = "bad_request"
	codeResultTooLarge = "result_too_large"
)

// Search k bounds: the shim's default and the largest k passed on.
const (
	defaultSearchK = 5
	maxSearchK     = 20
)

// toolRequest is one request frame from the code.
type toolRequest struct {
	Key   string          `json:"key"`
	ID    int64           `json:"id"`
	Op    string          `json:"op"`
	Name  string          `json:"name,omitempty"`
	Args  json.RawMessage `json:"args,omitempty"`
	Query string          `json:"query,omitempty"`
	K     int             `json:"k,omitempty"`
}

// toolAnswer is one answer frame to the code: a result, or an error code
// and message.
type toolAnswer struct {
	ID        int64           `json:"id"`
	Result    json.RawMessage `json:"result,omitempty"`
	ErrorCode string          `json:"error_code,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// writeFrame writes one frame: the 4-byte big-endian length, then body. A
// body over MaxFrameBytes is refused before anything is written.
func writeFrame(w io.Writer, body []byte) error {
	if len(body) > MaxFrameBytes {
		return ErrFrameTooLarge
	}
	buf := make([]byte, frameHeaderBytes+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[frameHeaderBytes:], body)
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("local.writeFrame: %w", err)
	}
	return nil
}

// readFrame reads one frame. A length prefix over max is ErrFrameTooLarge
// and no body byte is read (the caller closes the connection); a short read
// is io.ErrUnexpectedEOF (io.EOF when the stream ended before the prefix).
func readFrame(r io.Reader, max int) ([]byte, error) {
	var hdr [frameHeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if uint64(n) > uint64(max) {
		return nil, ErrFrameTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return body, nil
}

// decodeRequest parses one request body. A body that is not a JSON object
// is an error (the caller closes the connection: the key cannot be checked).
func decodeRequest(body []byte) (toolRequest, error) {
	var rq toolRequest
	if err := json.Unmarshal(body, &rq); err != nil {
		return toolRequest{}, fmt.Errorf("local.decodeRequest: %w", err)
	}
	return rq, nil
}

// encodeAnswer marshals one answer; an answer over MaxFrameBytes becomes a
// result_too_large error answer for the same id.
func encodeAnswer(a toolAnswer) []byte {
	if a.Result == nil && a.ErrorCode == "" {
		a.Result = json.RawMessage("null")
	}
	out, err := json.Marshal(a)
	if err != nil {
		out, _ = json.Marshal(toolAnswer{ID: a.ID, ErrorCode: codeBadRequest, Error: "the answer could not be encoded"})
		return out
	}
	if len(out) > MaxFrameBytes {
		out, _ = json.Marshal(toolAnswer{ID: a.ID, ErrorCode: codeResultTooLarge, Error: "the answer is over the 1 MiB frame cap"})
	}
	return out
}

// searchK bounds a requested k: 0 or less is the default, above the max is
// the max.
func searchK(k int) int {
	switch {
	case k <= 0:
		return defaultSearchK
	case k > maxSearchK:
		return maxSearchK
	}
	return k
}
