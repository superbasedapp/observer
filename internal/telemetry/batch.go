package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// ErrServerStop marks a server answer that tells this install to stop
// sending (403: no consent or no such install; 410: gone). The loop stops
// until the person changes the consent or the config, or the daemon
// restarts (TEL-S4); it never retries such an answer on a timer.
var ErrServerStop = errors.New("the telemetry server asked this install to stop sending")

// HTTP statuses the stop answer is made of (403 Forbidden, 410 Gone). The
// collector holds no HTTP client (TEL-S9): the reporter transport lives in
// internal/telemetry/reporterhttp, so the two codes are spelled here.
const (
	statusForbidden = 403
	statusGone      = 410
)

// StopStatus reports whether an HTTP status is a stop answer (ErrServerStop).
func StopStatus(status int) bool {
	return status == statusForbidden || status == statusGone
}

// IngestResponse is the POST /v1/ingest body (plan §D3 / server Accepted).
type IngestResponse struct {
	Accepted   int   `json:"accepted"`
	LastSeq    int64 `json:"last_seq"`
	Duplicate  bool  `json:"duplicate"`
	RetryAfter int   `json:"retry_after,omitempty"`
}

// EncodeEnvelope is the wire body for one envelope: JSON, gzip-compressed,
// refused when the uncompressed JSON exceeds the contract cap. Every transport
// (reporterd, the cloud telemetry lane) sends exactly these bytes.
func EncodeEnvelope(env *contract.Envelope) ([]byte, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	if len(raw) > contract.MaxUncompressedBytes {
		return nil, fmt.Errorf("%w: %d bytes", contract.ErrRateLimited, len(raw))
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip close: %w", err)
	}
	return buf.Bytes(), nil
}

// BuildEnvelope assembles one contract envelope from the staged rows above
// the DURABLE send watermark (last_ack_seq, read here — never passed in, so
// a caller cannot accidentally re-select acked rows), cut so the COMPRESSED
// body stays under MaxBatchBytes (plan §D3/A3). Rows that do not fit stay
// staged for the next cycle. Returns nil when there is nothing to send.
func (c *Collector) BuildEnvelope(ctx context.Context) (*contract.Envelope, int64, error) {
	iid, err := c.InstallID(ctx)
	if err != nil {
		return nil, 0, err
	}
	lastAck, err := c.LastAckSeq(ctx)
	if err != nil {
		return nil, 0, err
	}
	rows, err := c.store.StagedAfter(ctx, iid, lastAck)
	if err != nil {
		return nil, 0, fmt.Errorf("telemetry.BuildEnvelope: list: %w", err)
	}
	var events []contract.Event
	var maxSeq int64
	for _, r := range rows {
		var fields map[string]any
		if err := json.Unmarshal([]byte(r.Payload), &fields); err != nil {
			// A malformed staged row (bug, not data) is dropped honestly:
			// counted into dropped_count, never uploaded.
			_ = c.store.DropStaged(ctx, r.Seq)
			continue
		}
		events = append(events, contract.Event{
			Event: r.Event, EventVersion: 1,
			SchemaVersion:  SchemaVersion,
			TS:             r.CreatedAt,
			InstallID:      iid,
			Seq:            r.Seq,
			Classification: classificationFor(r.Event),
			Purpose:        purposeFor(r.Event),
			Fields:         fields,
		})
		maxSeq = r.Seq
	}
	if len(events) == 0 {
		return nil, lastAck, nil
	}

	// Byte cap: cut the batch so the compressed body stays under
	// MaxBatchBytes. Gzip of JSON repeats structure well; the estimate
	// below compresses incrementally rather than guessing a ratio.
	env := &contract.Envelope{
		EnvelopeVersion: contract.EnvelopeVersion,
		BatchUUID:       c.newUUID(),
		InstallID:       iid,
		SeqStart:        events[0].Seq,
		SeqEnd:          maxSeq,
		ClientVersion:   c.cfg.ClientVersion,
		OS:              runtimeOS(),
		Arch:            runtimeArch(),
		EventCount:      len(events),
		ClientTS:        c.now().UTC().Format(time.RFC3339),
		Events:          events,
	}
	for {
		raw, gz, err := measureLen(env)
		if err != nil {
			return nil, 0, err
		}
		if (gz <= c.cfg.MaxBatchBytes && raw <= maxUncompressedSend) || len(env.Events) <= 1 {
			// At or under both caps — or a single event already exceeds
			// one of them (oversized singleton; send anyway — the server
			// rejects it and the loop drops the batch honestly).
			return env, maxSeq, nil
		}
		// Drop the newest half and re-cut (drop-newest, keep order).
		keep := len(env.Events) / 2
		env.Events = env.Events[:keep]
		env.EventCount = keep
		env.SeqEnd = env.Events[keep-1].Seq
		maxSeq = env.SeqEnd
	}
}

// maxUncompressedSend is the client-side cap on the RAW (pre-gzip) wire
// size: half the server's contract.MaxUncompressedBytes, leaving headroom
// for envelope-key growth between contract versions. The raw cap matters as
// much as the compressed one: the server bounds the ingest body AFTER
// gunzipping, and repetitive telemetry JSON compresses ~10x, so a batch
// that fits the 256 KB compressed cap can decompress past 1 MiB and be
// rejected as bad_schema (found in the W2 cross-repo wire review).
const maxUncompressedSend = contract.MaxUncompressedBytes / 2

// measureLen returns the envelope's RAW (uncompressed) wire length and its
// gzip-compressed length — the cut loop caps BOTH.
func measureLen(env *contract.Envelope) (rawLen, gzLen int, err error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return 0, 0, fmt.Errorf("telemetry.measureLen: %w", err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return 0, 0, fmt.Errorf("telemetry.measureLen: write: %w", err)
	}
	if err := zw.Close(); err != nil {
		return 0, 0, fmt.Errorf("telemetry.measureLen: close: %w", err)
	}
	return len(raw), buf.Len(), nil
}

// LastAckSeq reads the durable send watermark: the highest seq the server
// has acked. BuildEnvelope excludes staged rows at or below it, so each
// event is uploaded at most once; acked rows stay staged for the derive
// dedup window (idempotent re-derives) and age out via the bounds
// enforcement, never re-sent.
func (c *Collector) LastAckSeq(ctx context.Context) (int64, error) {
	acked, err := c.store.LastAckSeq(ctx)
	if err != nil {
		return 0, fmt.Errorf("telemetry.LastAckSeq: %w", err)
	}
	return acked, nil
}

// Ack advances the watermark after a 200 (plan §D3: the client stores
// last_seq; the server dedupes on batch_uuid so a crash between send and
// ack replays the batch idempotently). Acked rows are NOT deleted: the
// bounds enforcement evicts them once they age out. Derive no longer needs
// them for dedup: each event's identity record outlives its staged row
// (telemetry_stage_keys, TEL-S10).
func (c *Collector) Ack(ctx context.Context, lastSeq int64) error {
	if err := c.store.Ack(ctx, lastSeq, c.now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("telemetry.Ack: %w", err)
	}
	return nil
}

// classificationFor returns the contract's classification for an event
// name ("" for unknown — BuildEnvelope never emits unknown names because
// Derive only stages known ones).
func classificationFor(event string) string {
	if pair, ok := contractPairs[event]; ok {
		return pair[0]
	}
	return ""
}

// purposeFor returns the contract's purpose for an event name.
func purposeFor(event string) string {
	if pair, ok := contractPairs[event]; ok {
		return pair[1]
	}
	return ""
}
