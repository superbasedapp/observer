# @superbased/sdk-apm

The add-on that lets `@superbased/sdk` send your app's logs, uncaught
exceptions and runtime metrics to superbased. It sends them over
OpenTelemetry (OTLP) to your organization's gateway, never to this machine.

The core SDK stays small. You add this package only when you want logs or
metrics.

## Install

```bash
npm i @superbased/sdk @superbased/sdk-apm
```

The package ships with the next SDK release. Until then, install it from a
checkout:

```bash
npm install /path/to/sdk/typescript /path/to/sdk/typescript-apm
```

Node 20.6 or later. `@superbased/sdk` is a peer dependency: install the same
version of both.

## Turn it on

You do not import this package to start it. `init()` in `@superbased/sdk`
loads it when you ask for logs or metrics:

```ts
import { init } from "@superbased/sdk";

init({ logs: "trace", metrics: "runtime" });
```

Logs and metrics need the online destination (`destination: "online"` or
`"both"`) with a gateway URL and an SDK key. With the local destination
nothing is sent, and `diagnostics().collectors` says `not_online`.

## Your loggers

pino:

```ts
import pino from "pino";
import { pinoStream } from "@superbased/sdk-apm";

const log = pino({}, pino.multistream([{ stream: process.stdout }, { stream: pinoStream() }]));
```

Put the multistream second, after pino's options (`{}` when you have none).
Given alone, pino reads it as options and writes to stdout only, so nothing
reaches superbased. `pinoStream()` on its own works either way:
`pino(pinoStream())`.

Use the stream in your own thread. A pino transport runs in a worker thread,
where the record loses its trace.

winston:

```ts
import winston from "winston";
import { winstonTransport } from "@superbased/sdk-apm";

const log = winston.createLogger({
  transports: [new winston.transports.Console(), winstonTransport()],
});
```

console: pass `logConsole: true` to `init()` (or set
`SUPERBASED_LOG_CONSOLE=true`). Your console output is unchanged.

A logged `Error` is sent with its type, message and stack. The record's
other fields are sent only with `logAttributes: true`, and never with
`captureContent: false`. With `captureContent: false` the stack goes without
messages: the error's name and the frames under it, and none of the causes
pino prints after them.

## What it sends

- Log records your log mode selects, through the SDK's rules: the level
  floor, the rate cap, the duplicate check (a line once a minute, or once
  per trace inside a sampled trace) and the caps.
- Uncaught exceptions and unhandled rejections, from Node's
  `uncaughtExceptionMonitor` event. Node still crashes as it would without
  the SDK. The record of the error that ends the process usually does not
  arrive: sending it is asynchronous and Node exits first. It arrives when
  the process lives on (another listener handles the error). Record an
  error where you catch it to be sure it arrives.
- Runtime metrics: `process.cpu.time`, `process.memory.usage`,
  `v8js.memory.heap.used`, `v8js.memory.heap.limit`, `v8js.gc.duration`,
  `nodejs.eventloop.delay.p99` and `nodejs.eventloop.utilization`. Always
  cumulative. Nothing else, and no host-wide metric.

The resource carries `service.instance.id` (a random id per process start)
and never the command line.

The full description, for every language: [Logs, exceptions and runtime
metrics](https://superbased.app/docs/sdk/logs-and-metrics).

## Development

```bash
npm install
npm run typecheck
npm test
```

`npm test` builds, then runs `test/collectors.test.mjs` (the collector
contract, `sdk/contract/collector-cases.json`, end to end against a stub
gateway) and `test/apm.test.mjs` (the add-on's own tests). It links the core
in `../typescript` as a dev dependency, so build that first
(`cd ../typescript && npm install && npm run build`).

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
