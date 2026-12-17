# superbased SDK for Java: the APM add-on

`app.superbased:superbased-sdk-apm` adds two things to the Java SDK
(`app.superbased:superbased-sdk`):

- log capture from Logback and Log4j2 (2.17 or later; tested with Logback
  1.5 and Log4j2 2.25);
- a small set of JVM runtime metrics.

They live in a separate package so the core SDK stays as light as it was.

Java 17 or later, Apache-2.0. The add-on has no API of its own. You put it on
the classpath and turn it on through the core SDK's options.

## Install

Not on Maven Central yet. Install both packages from a checkout into your
local Maven repository, the core first:

```bash
mvn -q -f /path/to/sdk/java install -DskipTests
```

```bash
mvn -q -f /path/to/sdk/java-apm install -DskipTests
```

```xml
<dependency>
  <groupId>app.superbased</groupId>
  <artifactId>superbased-sdk-apm</artifactId>
  <version>0.6.0</version>
</dependency>
```

The add-on depends on the core of the same version, so this one dependency
is enough. It does not bring Logback or Log4j2: it uses the one your app
already has.

## Turn it on

```java
Superbased.init(InitOptions.builder()
    .logs("trace")
    .metrics("runtime")
    .build());
```

Or `SUPERBASED_LOGS=trace` and `SUPERBASED_METRICS=runtime`.

## Logs

When logs are on and Logback or Log4j2 is the app's logging backend, the SDK
adds one appender, named `superbased`, to its root logger. You write no
appender configuration.

- The appender never changes a logger's level. A record your configuration
  filters out never reaches it.
- It stays attached when Logback is reset or Log4j2 reconfigures (a config
  file change, say).
- `shutdown()` removes it.
- Each record carries its message, level, logger name, time, code location,
  and the trace and span it was written in. MDC fields (Logback) or
  context data (Log4j2) go only with `logAttributes(true)`, and never with
  `captureContent(false)`. Markers and arguments are never sent.
- With `captureContent(false)` the stack trace goes without messages. The
  appenders get the stack as printed text, so the SDK keeps the error's
  class name and the frames that follow it, and leaves out the causes
  printed after them.
- The rate cap, duplicate check, content rules and the self-loop guard are
  the core SDK's, the same as for `java.util.logging`. The duplicate check
  uses the message template, so `log.info("user {} signed in", id)` counts as
  one message whatever `id` is. A line is kept once a minute, or once per
  trace inside a sampled trace.

Level mapping (OpenTelemetry severity numbers):

| Logback | Log4j2 | Severity |
|---|---|---|
| | FATAL | 21 |
| ERROR | ERROR | 17 |
| WARN | WARN | 13 |
| INFO | INFO | 9 |
| DEBUG | DEBUG | 5 |
| TRACE | TRACE | 1 |

## Runtime metrics

Six series, read from the JVM's own management beans (JFR stays off):

| Metric | Unit |
|---|---|
| `jvm.cpu.time` | s |
| `jvm.cpu.recent_utilization` | 1 |
| `jvm.memory.used` | By |
| `jvm.memory.limit` | By |
| `jvm.gc.duration` | s |
| `jvm.thread.count` | {thread} |

They are sent every `metricsInterval` (default 60 s) as cumulative values.
They carry numbers only: never the command line, the executable path or the
user the process runs as.

## Dependencies

The add-on adds these to the core's runtime jars, from OpenTelemetry Java
instrumentation 2.22.0-alpha:

- `opentelemetry-runtime-telemetry-java17` (and its `-java8` part);
- `opentelemetry-logback-appender-1.0` and `opentelemetry-log4j-appender-2.17`;
- `opentelemetry-instrumentation-api` and `opentelemetry-semconv`, plus
  `opentelemetry-api-incubator`.

`ApmInstallWeightTest` checks this list against `addon_allowed` in
`sdk/contract/collector-cases.json`.

## Build and test

Install the core first, then:

```bash
mvn -B test
```

`CollectorCasesTest` runs the add-on's sections of
`../contract/collector-cases.json` (`runtime_metrics`, `level_mapping`) and
checks both appenders end to end. Logback and Log4j2 are test dependencies
only. CI builds the core and the add-on in one Maven reactor
(`scripts/ci/sdk.sh java`).
