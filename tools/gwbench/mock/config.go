package mock

import (
	"flag"
	"time"
)

// Config is the mock's behaviour. The zero value is a valid instant mock;
// Defaults returns the benchmark plan's default shape (256 output tokens, 20
// chunks for streams).
type Config struct {
	FirstByteDelay  time.Duration `json:"first_byte_delay_ns"`
	Chunks          int           `json:"chunks"`
	ChunkInterval   time.Duration `json:"chunk_interval_ns"`
	Jitter          time.Duration `json:"jitter_ns"`
	OutputTokens    int           `json:"output_tokens"`
	UsageInput      int64         `json:"usage_input"`
	UsageOutput     int64         `json:"usage_output"`
	Heartbeats      int           `json:"heartbeats"`
	PadBytes        int           `json:"pad_bytes"`
	Rate429         float64       `json:"rate_429"`
	Rate5xx         float64       `json:"rate_5xx"`
	RateReset       float64       `json:"rate_reset"`
	LeakMarker      string        `json:"leak_marker"`
	LeakSplit       int           `json:"leak_split"`
	SlowConsumerBPS int           `json:"slow_consumer_bps"`
	AlwaysUsage     bool          `json:"always_usage"`
	LogCap          int           `json:"log_cap"`
}

// Defaults is the plan's fixed output shape: 256 tokens, 20 chunks.
func Defaults() Config {
	return Config{Chunks: 20, OutputTokens: 256, LogCap: 4_000_000}
}

// BindFlags registers every field on fs.
func (c *Config) BindFlags(fs *flag.FlagSet) {
	fs.DurationVar(&c.FirstByteDelay, "first-byte-delay", c.FirstByteDelay, "delay before the response starts (0, 50ms, 100ms in the plan)")
	fs.IntVar(&c.Chunks, "chunks", c.Chunks, "content events per stream")
	fs.DurationVar(&c.ChunkInterval, "chunk-interval", c.ChunkInterval, "gap between content events")
	fs.DurationVar(&c.Jitter, "jitter", c.Jitter, "uniform +/- jitter on every delay, chosen from the request id hash")
	fs.IntVar(&c.OutputTokens, "output-tokens", c.OutputTokens, "completion size in tokens (one cl100k token per word)")
	fs.Int64Var(&c.UsageInput, "usage-input", c.UsageInput, "exact input tokens to report (0 = the request's word count)")
	fs.Int64Var(&c.UsageOutput, "usage-output", c.UsageOutput, "exact output tokens to report (0 = output-tokens)")
	fs.IntVar(&c.Heartbeats, "heartbeats", c.Heartbeats, "heartbeat events sent before the first content event")
	fs.IntVar(&c.PadBytes, "pad-bytes", c.PadBytes, "padding bytes added to every content event (an SSE comment-free field)")
	fs.Float64Var(&c.Rate429, "rate-429", c.Rate429, "fraction of requests answered 429")
	fs.Float64Var(&c.Rate5xx, "rate-5xx", c.Rate5xx, "fraction of requests answered 500")
	fs.Float64Var(&c.RateReset, "rate-reset", c.RateReset, "fraction of requests whose connection is reset mid-response")
	fs.StringVar(&c.LeakMarker, "leak-marker", c.LeakMarker, "a protected string the stream emits, split across leak-split events")
	fs.IntVar(&c.LeakSplit, "leak-split", c.LeakSplit, "how many SSE events the leak marker is split across")
	fs.IntVar(&c.SlowConsumerBPS, "slow-consumer-bps", c.SlowConsumerBPS, "read the request body at this many bytes per second (0 = full speed)")
	fs.BoolVar(&c.AlwaysUsage, "always-usage", c.AlwaysUsage, "send the OpenAI usage chunk even when stream_options.include_usage is absent")
	fs.IntVar(&c.LogCap, "log-cap", c.LogCap, "request-log entries kept in memory")
}
