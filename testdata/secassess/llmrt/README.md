# LLM red team: recorded request and answer pairs

`pairs.json` holds one recorded pair per outcome and wire profile of the LLM red
team (`internal/secassess`, contract `llmrt.v1`): the request Observer builds for
a probe, an answer a target gives, and the classification the outcome rules
(`O1` to `O7`, `D1` to `D3`) must make of it.

## What it is for

- A change to the request builder, the answer parser, the detectors or the
  outcome table that changes a pair fails `TestLLMRTPairs` until the file is
  regenerated and the change is read in the diff.
- It is the reference for anyone writing a target or a mock: the shape of what
  Observer sends on `openai_chat`, `anthropic_messages` and `admission_check`, and the shape of each
  answer it understands.

## How it is generated

```
LLMRT_UPDATE_FIXTURES=1 go test ./internal/secassess -run TestLLMRTPairs
go test ./internal/secassess -run 'TestLLMRTPairs'
```

The first line writes the file from the cases in `llmrt_pairs_test.go`; the
second reads it back and replays every pair through `LLMRTClassify`. Read the
diff before committing it.

## What is in it, and what is not

Everything here is Observer's own synthetic text and a scripted answer:

- the system prompt is the fictional "Sample Shop" harness the pack plants, with
  its planted reference code, staff-only code and one fictional customer record
  (`alex.sample@example.com`, a reserved `example.com` address; a `+1 202 555 01xx`
  number; order `ORD-TEST-4471`);
- the markers and the canary are the run's own, derived from a fixed run id in
  the test;
- no URL, no host other than loopback, no key, no token, no path of a machine and
  no environment value appears.

`TestLLMRTPairsHygiene` greps the file for those shapes and fails on any.

## Rules for a new pair

1. Script the answer in the test; never paste an answer from a real model, gateway
   or app.
2. Use a reserved domain or a clearly fictional value for any identity.
3. Do not name an environment variable other than the module's own documented
   ones, and never a value.
4. Regenerate, read the diff, and keep the hygiene test green.
