"""Logs, uncaught exceptions and runtime metrics: the rules, with no I/O.

The contract is ``sdk/contract/collector-cases.json`` (prose:
``docs/plans/plane-a-sdk-buildout/contracts/collectors.md``). This module
holds what every runtime path shares and the contract runner checks row by
row: the options and their environment variables, the log modes and floors,
the level mapping, the rate cap and duplicate check over a clock the caller
passes in, the drop summary, the self-loop rule, the shaping of one record
(``capture_content``, ``mask``, the caps, the extra fields), the exception
attributes, the serverless markers, the whoami reading and the export
answers. The runtime (``_logs.py``, ``_metrics.py``) calls these with plain
values.
"""

from __future__ import annotations

import email.utils
import json
import logging
import sys
import traceback
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

# --- options ---------------------------------------------------------------------

OFF = "off"
ERRORS = "errors"
TRACE = "trace"
ALL = "all"
LOG_MODES = (OFF, ERRORS, TRACE, ALL)
RUNTIME = "runtime"
METRICS_VALUES = (OFF, RUNTIME)

SOURCE_ARGUMENT = "argument"
SOURCE_ENV = "env"
SOURCE_DEFAULT = "default"

# Severity numbers (OpenTelemetry).
SEV_TRACE, SEV_DEBUG, SEV_INFO, SEV_WARN, SEV_ERROR, SEV_FATAL = 1, 5, 9, 13, 17, 21

# The default floor of each mode (None: the mode exports nothing).
DEFAULT_FLOORS: Dict[str, Optional[int]] = {OFF: None, ERRORS: SEV_ERROR, TRACE: SEV_INFO, ALL: SEV_WARN}

# log_level's names; an alias reads as its canonical severity.
LEVEL_NAMES: Dict[str, int] = {
    "TRACE": SEV_TRACE,
    "DEBUG": SEV_DEBUG,
    "INFO": SEV_INFO,
    "WARN": SEV_WARN,
    "WARNING": SEV_WARN,
    "ERROR": SEV_ERROR,
    "FATAL": SEV_FATAL,
    "CRITICAL": SEV_FATAL,
}
_CANONICAL = {SEV_TRACE: "TRACE", SEV_DEBUG: "DEBUG", SEV_INFO: "INFO", SEV_WARN: "WARN", SEV_ERROR: "ERROR", SEV_FATAL: "FATAL"}

ENV_LOGS = "SUPERBASED_LOGS"
ENV_LOG_LEVEL = "SUPERBASED_LOG_LEVEL"
ENV_LOG_RATE = "SUPERBASED_LOG_RATE"
ENV_LOG_BODY_MAX_CHARS = "SUPERBASED_LOG_BODY_MAX_CHARS"
ENV_LOG_ATTRIBUTES = "SUPERBASED_LOG_ATTRIBUTES"
ENV_METRICS = "SUPERBASED_METRICS"
ENV_METRICS_INTERVAL_MS = "SUPERBASED_METRICS_INTERVAL_MS"

# The integer options: (env, min, max, default).
INT_OPTIONS: Dict[str, Tuple[str, int, int, int]] = {
    "log_rate": (ENV_LOG_RATE, 1, 10000, 100),
    "log_body_max_chars": (ENV_LOG_BODY_MAX_CHARS, 256, 8000, 4096),
    "metrics_interval_ms": (ENV_METRICS_INTERVAL_MS, 10000, 600000, 60000),
}

# Booleans read as the SDK's other boolean variables (SUPERBASED_CAPTURE_CONTENT).
_FALSE_WORDS = ("0", "false", "no", "off", "")


@dataclass(frozen=True)
class CollectorOptions:
    """The resolved collector options. ``log_floor`` is the severity a record
    needs (None when logs are off); ``log_burst`` is always 2 x log_rate.
    ``warnings`` are the env values that were ignored and the floor note, one
    line each; each names its variable (or option)."""

    logs: str = OFF
    logs_source: str = SOURCE_DEFAULT
    log_floor: Optional[int] = None
    log_rate: int = 100
    log_body_max_chars: int = 4096
    log_attributes: bool = False
    metrics: str = OFF
    metrics_source: str = SOURCE_DEFAULT
    metrics_interval_ms: int = 60000
    warnings: Tuple[str, ...] = field(default=(), compare=False)

    @property
    def log_burst(self) -> int:
        return 2 * self.log_rate


def _env(env: Mapping[str, str], name: str) -> str:
    """The env value, trimmed ("" when unset or empty)."""
    return (env.get(name) or "").strip()


def _digits(raw: str) -> Optional[int]:
    return int(raw) if raw and raw.isascii() and raw.isdigit() else None


def level_severity(name: Any) -> Optional[int]:
    """The severity of a log_level name (any case, trimmed), or None."""
    if not isinstance(name, str):
        return None
    return LEVEL_NAMES.get(name.strip().upper())


def resolve_options(
    env: Mapping[str, str],
    *,
    logs: Optional[str] = None,
    log_level: Optional[str] = None,
    log_rate: Optional[int] = None,
    log_body_max_chars: Optional[int] = None,
    log_attributes: Optional[bool] = None,
    metrics: Optional[str] = None,
    metrics_interval: Optional[float] = None,
) -> CollectorOptions:
    """The collector options: the argument, then the ``SUPERBASED_*``
    variable, then the default. An argument that does not parse or is out of
    range raises ValueError; an env value that does is ignored with one
    warning naming the variable. ``metrics_interval`` is seconds (the env
    variable is milliseconds)."""
    warnings: List[str] = []

    def enum(arg: Optional[str], name: str, env_name: str, values: Sequence[str]) -> Tuple[str, str]:
        if arg is not None:
            v = arg.strip().lower() if isinstance(arg, str) else None
            if v not in values:
                raise ValueError(f"{name} must be one of {', '.join(values)}, got {arg!r}")
            return v, SOURCE_ARGUMENT
        raw = _env(env, env_name)
        if raw:
            v = raw.lower()
            if v in values:
                return v, SOURCE_ENV
            warnings.append(f"{env_name}={raw!r} is not one of {', '.join(values)}; ignored")
        return values[0], SOURCE_DEFAULT

    def integer(arg: Any, name: str) -> int:
        env_name, lo, hi, default = INT_OPTIONS[name]
        if arg is not None:
            if isinstance(arg, bool) or not isinstance(arg, int) or not lo <= arg <= hi:
                raise ValueError(f"{name} must be an integer in {lo}..{hi}, got {arg!r}")
            return int(arg)
        raw = _env(env, env_name)
        if raw:
            v = _digits(raw)
            if v is not None and lo <= v <= hi:
                return v
            warnings.append(f"{env_name}={raw!r} is not an integer in {lo}..{hi}; ignored")
        return default

    mode, mode_source = enum(logs, "logs", ENV_LOGS, LOG_MODES)
    metrics_v, metrics_source = enum(metrics, "metrics", ENV_METRICS, METRICS_VALUES)

    level: Optional[int] = None
    level_origin = ""
    if log_level is not None:
        level = level_severity(log_level)
        if level is None:
            raise ValueError(f"log_level must be one of {', '.join(LEVEL_NAMES)}, got {log_level!r}")
        level_origin = f"log_level={log_level!r}"
    else:
        raw = _env(env, ENV_LOG_LEVEL)
        if raw:
            level = level_severity(raw)
            if level is None:
                warnings.append(f"{ENV_LOG_LEVEL}={raw!r} is not one of {', '.join(LEVEL_NAMES)}; ignored")
            else:
                level_origin = f"{ENV_LOG_LEVEL}={raw!r}"

    floor = DEFAULT_FLOORS[mode]
    if floor is not None and level is not None:
        if mode == ERRORS and level < SEV_ERROR:
            warnings.append(f"{level_origin} is below ERROR and has no effect in logs mode errors (the floor stays ERROR); use logs='all' for lower levels")
        else:
            floor = level

    if metrics_interval is not None:
        if isinstance(metrics_interval, bool) or not isinstance(metrics_interval, (int, float)):
            raise ValueError(f"metrics_interval must be a number of seconds in 10..600, got {metrics_interval!r}")
        interval_ms = integer(int(round(float(metrics_interval) * 1000)), "metrics_interval_ms") if 10 <= metrics_interval <= 600 else None
        if interval_ms is None:
            raise ValueError(f"metrics_interval must be a number of seconds in 10..600, got {metrics_interval!r}")
    else:
        interval_ms = integer(None, "metrics_interval_ms")

    if log_attributes is not None:
        if not isinstance(log_attributes, bool):
            raise ValueError(f"log_attributes must be True or False, got {log_attributes!r}")
        attrs = log_attributes
    else:
        raw_attr = env.get(ENV_LOG_ATTRIBUTES)
        attrs = raw_attr is not None and raw_attr.strip().lower() not in _FALSE_WORDS

    return CollectorOptions(
        logs=mode,
        logs_source=mode_source,
        log_floor=floor,
        log_rate=integer(log_rate, "log_rate"),
        log_body_max_chars=integer(log_body_max_chars, "log_body_max_chars"),
        log_attributes=attrs,
        metrics=metrics_v,
        metrics_source=metrics_source,
        metrics_interval_ms=interval_ms,
        warnings=tuple(warnings),
    )


def level_name(severity: Optional[int]) -> str:
    """A floor's canonical name ("" for None)."""
    if severity is None:
        return ""
    return _CANONICAL.get(severity, str(severity))


# --- selection ---------------------------------------------------------------------

SPAN_NONE = "none"
SPAN_SAMPLED = "sampled"
SPAN_UNSAMPLED = "unsampled"


def select(mode: str, floor: Optional[int], severity: int, span: str) -> bool:
    """Whether a record of ``severity`` is exported in ``mode`` (contract
    log_modes): errors takes max(ERROR, floor) anywhere; trace takes the
    floor while a sampled span is active, plus max(ERROR, floor) anywhere;
    all takes the floor anywhere. Severity 0 reads as INFO."""
    if mode == OFF or floor is None:
        return False
    sev = severity if severity > 0 else SEV_INFO
    errors_floor = max(SEV_ERROR, floor)
    if mode == ERRORS:
        return sev >= errors_floor
    if mode == TRACE:
        return (span == SPAN_SAMPLED and sev >= floor) or sev >= errors_floor
    if mode == ALL:
        return sev >= floor
    return False


# Python logging level -> severity (the OpenTelemetry Python bridge's table):
# each standard level plus up to three steps above it; below DEBUG is
# unspecified (0), above CRITICAL + 3 is FATAL4.
_STD_BASES = ((50, SEV_FATAL), (40, SEV_ERROR), (30, SEV_WARN), (20, SEV_INFO), (10, SEV_DEBUG))


def severity_of(levelno: int) -> int:
    """The severity number of a Python ``logging`` level (contract
    level_mapping: CRITICAL 21, ERROR 17, WARNING 13, INFO 9, DEBUG 5)."""
    if levelno < 10:
        return 0
    if levelno > 53:
        return 24
    for base, sev in _STD_BASES:
        if levelno >= base:
            return sev + min(levelno - base, 3)
    return 0


# --- volume: the duplicate check, the rate cap, the drop summary ----------------------

UNITS_PER_TOKEN = 60000
DEDUP_WINDOW_MS = 60000
DEDUP_MAX_KEYS = 1024


RESERVE_DIVISOR = 5


def reserve_tokens(rate: int) -> int:
    """The tokens kept for ERROR and above (contract rate_cap): a fifth of
    the burst (2 x rate), rounded down, raised to 1 when the burst has room
    for it."""
    burst = 2 * rate
    if burst < 2:
        return 0
    return max(1, burst // RESERVE_DIVISOR)


class RateCap:
    """A token bucket in integer units, so every SDK gets the same counts
    (contract rate_cap): a token is 60000 units, the bucket holds at most
    2 x rate tokens, starts full at ``start_ms`` and refills ``rate`` units
    per millisecond. A record below ERROR never takes it under the reserve
    (``reserve_tokens``); ERROR and above may spend it."""

    def __init__(self, rate: int, start_ms: int = 0) -> None:
        self.rate = rate
        self.capacity = 2 * rate * UNITS_PER_TOKEN
        self.units = self.capacity
        self.last = start_ms
        self.reserve = reserve_tokens(rate) * UNITS_PER_TOKEN

    def take(self, t_ms: int, severity: int = SEV_ERROR) -> bool:
        if t_ms > self.last:
            self.units = min(self.capacity, self.units + (t_ms - self.last) * self.rate)
            self.last = t_ms
        need = UNITS_PER_TOKEN if severity >= SEV_ERROR else self.reserve + UNITS_PER_TOKEN
        if self.units >= need:
            self.units -= UNITS_PER_TOKEN
            return True
        return False


def dedup_key(scope: str, severity: int, template: Any, span: str = SPAN_NONE, trace_id: int = 0) -> Tuple[Any, ...]:
    """The duplicate key (contract dedup): the logger, the severity and the
    template, and the trace id when the record is written while a sampled
    span is active, so the same line is kept once per trace (ruling L-495,
    7). Outside a trace, or in an unsampled one, no trace id."""
    if span == SPAN_SAMPLED and trace_id:
        return (scope, severity, template, trace_id)
    return (scope, severity, template)


class Dedup:
    """Duplicate suppression (contract dedup): the first record of a key
    opens a 60 s window; the same key inside it is a duplicate; at most
    ``max_keys`` windows are kept, a new key past that forgetting the window
    that started first (insertion order is start order: a reopened window
    moves to the end, so of windows that started in the same millisecond the
    one opened first goes first)."""

    def __init__(self, window_ms: int = DEDUP_WINDOW_MS, max_keys: int = DEDUP_MAX_KEYS) -> None:
        self.window_ms = window_ms
        self.max_keys = max_keys
        self._windows: "OrderedDict[Tuple[Any, ...], int]" = OrderedDict()

    def duplicate(self, key: Tuple[Any, ...], t_ms: int) -> bool:
        start = self._windows.get(key)
        if start is not None and t_ms - start < self.window_ms:
            return True
        if start is not None:
            del self._windows[key]
        elif len(self._windows) >= self.max_keys:
            self._windows.popitem(last=False)
        self._windows[key] = t_ms
        return False


# Drop reasons. "self" (the self-loop guard) is in diagnostics only, never in
# the summary.
RATE_CAP, DUPLICATE, QUEUE_FULL, PAUSED, SELF = "rate_cap", "duplicate", "queue_full", "paused", "self"
DROP_KEYS = (RATE_CAP, DUPLICATE, QUEUE_FULL, PAUSED, SELF)
SUMMARY_KEYS = (RATE_CAP, DUPLICATE, QUEUE_FULL, PAUSED)

SUMMARY_INTERVAL_MS = 60000
SUMMARY_SCOPE = "superbased"
SUMMARY_SEVERITY = SEV_WARN
SUMMARY_SEVERITY_TEXT = "WARN"
SUMMARY_BODY = "superbased: {total} log records dropped in the last 60 s. {reasons}"
SUMMARY_REASONS_SEPARATOR = " "
# One sentence per reason with a count, in this order, saying what to do.
SUMMARY_REASONS = (
    (RATE_CAP, "Over the rate cap of {log_rate} a minute: {n} (raise SUPERBASED_LOG_RATE to keep more)."),
    (DUPLICATE, "Repeats of a line already sent: {n} (a line is kept once a minute, or once per trace inside a sampled trace)."),
    (QUEUE_FULL, "Send queue full: {n} (the gateway answered too slowly or not at all)."),
    (PAUSED, "Logs paused by the plan's logs cap: {n} (they resume when the cap resets)."),
)
SUMMARY_ATTRIBUTE_PREFIX = "sbo.logs.dropped."


def summary_total(counts: Mapping[str, int]) -> int:
    return sum(int(counts.get(k, 0)) for k in SUMMARY_KEYS)


def summary_body(counts: Mapping[str, int], log_rate: int) -> str:
    """The summary's line: the total, then a sentence for each reason that
    dropped something."""
    reasons = [text.format(n=int(counts.get(k, 0)), log_rate=log_rate) for k, text in SUMMARY_REASONS if int(counts.get(k, 0)) > 0]
    return SUMMARY_BODY.format(total=summary_total(counts), reasons=SUMMARY_REASONS_SEPARATOR.join(reasons))


def summary_attributes(counts: Mapping[str, int]) -> Dict[str, int]:
    return {SUMMARY_ATTRIBUTE_PREFIX + k: int(counts.get(k, 0)) for k in SUMMARY_KEYS}


# --- the self-loop guard -------------------------------------------------------------

# Loggers whose records are never exported: the SDK's own and the
# OpenTelemetry exporters' (an export failure would log, export and loop).
DROP_LOGGER_PREFIXES = ("superbased_sdk", "opentelemetry")


def own_logger(name: str) -> bool:
    """Whether ``name`` is one of DROP_LOGGER_PREFIXES or below one."""
    return any(name == p or name.startswith(p + ".") for p in DROP_LOGGER_PREFIXES)


# --- the content of one record -------------------------------------------------------

TRUNCATED_MARK = "…[truncated]"
STACK_MAX_LINES = 300
STACK_MAX_CHARS = 16384
STACK_MARKER_HEAD = "…[truncated]\n"
EXTRAS_MAX_KEYS = 32
EXTRAS_MAX_KEY_CHARS = 128
EXTRAS_MAX_VALUE_CHARS = 512

BODY_KEY = "log.body"
EXC_TYPE = "exception.type"
EXC_MESSAGE = "exception.message"
EXC_STACKTRACE = "exception.stacktrace"
CODE_FUNCTION = "code.function.name"
CODE_FILE = "code.file.path"
CODE_LINE = "code.line.number"
ALLOWED_ATTRIBUTES = frozenset(
    {
        EXC_TYPE,
        EXC_MESSAGE,
        EXC_STACKTRACE,
        CODE_FUNCTION,
        CODE_FILE,
        CODE_LINE,
        "code.function",
        "code.filepath",
        "code.lineno",
        "code.namespace",
    }
)


def cap_text(value: str, max_chars: int) -> str:
    """``value`` cut to ``max_chars`` code points plus the mark."""
    if max_chars > 0 and len(value) > max_chars:
        return value[:max_chars] + TRUNCATED_MARK
    return value


def cap_stacktrace(stack: str) -> str:
    """A Python stack within 300 lines and 16,384 code points, cut on the
    side that keeps the innermost frame (Python prints it last): the last
    lines, then the last code points, after the marker. Within both bounds
    it is unchanged."""
    lines = stack.split("\n")
    cut = False
    if len(lines) > STACK_MAX_LINES:
        lines = lines[len(lines) - STACK_MAX_LINES :]
        cut = True
    text = "\n".join(lines)
    if len(text) > STACK_MAX_CHARS:
        text = text[len(text) - STACK_MAX_CHARS :]
        cut = True
    return STACK_MARKER_HEAD + text if cut else stack


def stringify(value: Any) -> str:
    """An extra field's value as a string: a string as is, a scalar as
    JSON writes it, anything else as compact JSON (else ``str``)."""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        try:
            return str(value)
        except Exception:  # noqa: BLE001 - a value that cannot print is dropped by the caller
            return ""


MaskFn = Callable[[Any, str], Any]


class Masker:
    """Runs the app's ``mask(value, key)`` on one value: None drops it, a
    hook that raises drops it and counts a mask error (never the record);
    ``on_error`` gets the one-line reason."""

    def __init__(self, mask: Optional[MaskFn], on_error: Optional[Callable[[str], None]] = None) -> None:
        self.mask = mask
        self.on_error = on_error
        self.errors = 0

    def __call__(self, value: Optional[str], key: str) -> Optional[str]:
        if value is None or self.mask is None:
            return value
        try:
            out = self.mask(value, key)
        except Exception as exc:  # noqa: BLE001 - fail safe: drop the value, keep the record
            self.errors += 1
            if self.on_error is not None:
                self.on_error(f"mask({key}): {type(exc).__name__}: {exc}"[:500])
            return None
        if out is None:
            return None
        return out if isinstance(out, str) else stringify(out)


@dataclass
class RawRecord:
    """What a runtime hands to ``shape``: the formatted message, the
    exception (type, message, stack) when the record carries one, the code
    location and the logger's extra fields."""

    body: Optional[str] = None
    exc_type: str = ""
    exc_message: Optional[str] = None
    exc_stacktrace: Optional[str] = None
    code_function: str = ""
    code_file: str = ""
    code_line: int = 0
    extras: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ShapeRules:
    capture_content: bool = True
    log_body_max_chars: int = 4096
    log_attributes: bool = False


def shape(raw: RawRecord, rules: ShapeRules, masker: Masker) -> Tuple[Optional[str], Dict[str, Any]]:
    """(body, attributes) of one record (contract content): capture_content
    off drops the body, exception.message and every extra field (even with
    log_attributes on), and the caller hands a message-free stack
    (``exception_fields``); ``mask`` runs on the body, exception.message,
    exception.stacktrace and each extra; then the caps. The exception type
    and the code location are always kept."""
    body = raw.body if rules.capture_content else None
    body = masker(body, BODY_KEY)
    if body is not None:
        body = cap_text(body, rules.log_body_max_chars)
    attrs: Dict[str, Any] = {}
    if raw.exc_type:
        attrs[EXC_TYPE] = raw.exc_type
        msg = raw.exc_message if rules.capture_content else None
        msg = masker(msg, EXC_MESSAGE)
        if msg is not None:
            attrs[EXC_MESSAGE] = cap_text(msg, rules.log_body_max_chars)
        stack = masker(raw.exc_stacktrace, EXC_STACKTRACE)
        if stack:
            attrs[EXC_STACKTRACE] = cap_stacktrace(stack)
    if raw.code_function:
        attrs[CODE_FUNCTION] = raw.code_function
    if raw.code_file:
        attrs[CODE_FILE] = raw.code_file
    if raw.code_line:
        attrs[CODE_LINE] = int(raw.code_line)
    # Extras are content: with capture_content off none leaves, even with
    # log_attributes on (ruling L-494).
    if rules.capture_content and rules.log_attributes and raw.extras:
        for k, v in shape_extras(raw.extras, masker).items():
            attrs.setdefault(k, v)
    return body, attrs


def shape_extras(extras: Mapping[str, Any], masker: Masker) -> Dict[str, str]:
    """The extra fields that leave the process: a key over 128 characters
    or an allowed attribute's name is dropped; the 32 smallest keys are kept;
    each value is stringified, masked and capped at 512 code points."""
    keys = sorted(k for k in extras if isinstance(k, str) and len(k) <= EXTRAS_MAX_KEY_CHARS and k not in ALLOWED_ATTRIBUTES)
    out: Dict[str, str] = {}
    for k in keys[:EXTRAS_MAX_KEYS]:
        v = masker(stringify(extras[k]), k)
        if v is not None:
            out[k] = cap_text(v, EXTRAS_MAX_VALUE_CHARS)
    return out


# --- exceptions ------------------------------------------------------------------------


def exception_type_name(tp: Any) -> str:
    """Python's fully qualified type: module.qualname, no module for builtins."""
    name = getattr(tp, "__qualname__", None) or getattr(tp, "__name__", None) or str(tp)
    mod = getattr(tp, "__module__", "") or ""
    return name if mod in ("", "builtins") else f"{mod}.{name}"


def exception_fields(exc_type: Any, exc: Any, tb: Any, capture_content: bool = True) -> Tuple[str, str, str]:
    """(exception.type, exception.message, exception.stacktrace). With
    ``capture_content`` on the stack is ``traceback.format_exception``,
    chained causes included, unedited; off, it is
    :func:`stack_without_messages` (contract content, ruling L-494)."""
    tp = exc_type if exc_type is not None else type(exc)
    try:
        message = str(exc)
    except Exception:  # noqa: BLE001
        message = f"<unprintable {exception_type_name(tp)}>"
    try:
        stack = "".join(traceback.format_exception(tp, exc, tb)) if capture_content else stack_without_messages(tp, exc, tb)
    except Exception:  # noqa: BLE001
        stack = ""
    return exception_type_name(tp), message, stack


_CAUSE_MESSAGE = "\nThe above exception was the direct cause of the following exception:\n\n"
_CONTEXT_MESSAGE = "\nDuring handling of the above exception, another exception occurred:\n\n"
_RECURSIVE_CUTOFF = 3  # the traceback module folds a frame repeated more often than this
_STDIN_RENAME = sys.version_info >= (3, 13)


def stack_without_messages(exc_type: Any, exc: Any, tb: Any) -> str:
    """The traceback ``traceback.format_exception`` prints, built from the
    exception object with every message left out: each exception line (the
    exception, its chained causes and contexts, the members of an exception
    group) carries its type alone; a frame keeps its file, line and function
    but not its source line (``raise ValueError("...")`` repeats a literal
    message); notes and a SyntaxError's text are left out. The frame lines,
    their order and the chain and group layout are the traceback module's,
    so the server reads the same top frame as from the full rendering."""
    te = traceback.TracebackException(exc_type, exc, tb, lookup_lines=False)
    out: List[str] = []
    _format_bare(te, _GroupContext(), out)
    return "".join(out)


class _GroupContext:
    """The traceback module's exception-group margins (its
    ``_ExceptionPrintContext``): two spaces a level, then the margin."""

    def __init__(self) -> None:
        self.depth = 0
        self.need_close = False

    def indent(self) -> str:
        return " " * (2 * self.depth)

    def emit(self, out: List[str], text: str, margin: str = "|") -> None:
        prefix = self.indent() + (margin + " " if self.depth else "")
        out.extend(prefix + line for line in text.splitlines(keepends=True))


def _type_line(te: Any) -> str:
    """An exception line: the type as the traceback module spells it (no
    module for builtins and __main__), never the message."""
    if hasattr(te, "exc_type_qualname"):  # Python 3.13+
        name, mod = te.exc_type_qualname, te.exc_type_module
    else:
        tp = te.exc_type
        name, mod = (getattr(tp, "__qualname__", None), getattr(tp, "__module__", None)) if tp is not None else (None, None)
    if not name:
        return ""
    return (name if mod in ("__main__", "builtins", None) else f"{mod}.{name}") + "\n"


def _frame_lines(stack: Any) -> str:
    """The frames as ``StackSummary.format`` prints them, without the source
    lines; a frame repeated more than three times is folded the same way."""
    rows: List[str] = []
    last: Optional[Tuple[Any, Any, Any]] = None
    count = 0
    for f in stack:
        key = (f.filename, f.lineno, f.name)
        if last is None or key != last or f.lineno is None:
            if count > _RECURSIVE_CUTOFF:
                n = count - _RECURSIVE_CUTOFF
                rows.append(f"  [Previous line repeated {n} more time{'s' if n > 1 else ''}]\n")
            last, count = key, 0
        count += 1
        if count > _RECURSIVE_CUTOFF:
            continue
        filename = f.filename
        if _STDIN_RENAME and filename.startswith("<stdin-") and filename.endswith(">"):
            filename = "<stdin>"  # as Python 3.13's traceback module prints it
        rows.append(f'  File "{filename}", line {f.lineno}, in {f.name}\n')
    if count > _RECURSIVE_CUTOFF:
        n = count - _RECURSIVE_CUTOFF
        rows.append(f"  [Previous line repeated {n} more time{'s' if n > 1 else ''}]\n")
    return "".join(rows)


def _format_bare(te: Any, ctx: _GroupContext, out: List[str]) -> None:
    """``TracebackException.format`` (chain on) with the messages left out."""
    chain: List[Tuple[Optional[str], Any]] = []
    cur = te
    while cur is not None:
        if cur.__cause__ is not None:
            msg, nxt = _CAUSE_MESSAGE, cur.__cause__
        elif cur.__context__ is not None and not cur.__suppress_context__:
            msg, nxt = _CONTEXT_MESSAGE, cur.__context__
        else:
            msg, nxt = None, None
        chain.append((msg, cur))
        cur = nxt
    for msg, cur in reversed(chain):
        if msg is not None:
            ctx.emit(out, msg)
        members = getattr(cur, "exceptions", None)  # an exception group (Python 3.11+)
        if members is None:
            if cur.stack:
                ctx.emit(out, "Traceback (most recent call last):\n")
                ctx.emit(out, _frame_lines(cur.stack))
            ctx.emit(out, _type_line(cur))
            continue
        max_depth = getattr(cur, "max_group_depth", 10)
        max_width = getattr(cur, "max_group_width", 15)
        if ctx.depth > max_depth:
            ctx.emit(out, f"... (max_group_depth is {max_depth})\n")
            continue
        toplevel = ctx.depth == 0
        if toplevel:
            ctx.depth += 1
        if cur.stack:
            ctx.emit(out, "Exception Group Traceback (most recent call last):\n", margin="+" if toplevel else "|")
            ctx.emit(out, _frame_lines(cur.stack))
        ctx.emit(out, _type_line(cur))
        total = len(members)
        n = total if total <= max_width else max_width + 1
        ctx.need_close = False
        for i in range(n):
            last_member = i == n - 1
            if last_member:
                ctx.need_close = True
            truncated = i >= max_width
            title = f"{i + 1}" if not truncated else "..."
            out.append(ctx.indent() + ("+-" if i == 0 else "  ") + f"+---------------- {title} ----------------\n")
            ctx.depth += 1
            if not truncated:
                _format_bare(members[i], ctx, out)
            else:
                remaining = total - max_width
                ctx.emit(out, f"and {remaining} more exception{'s' if remaining > 1 else ''}\n")
            if last_member and ctx.need_close:
                out.append(ctx.indent() + "+------------------------------------\n")
                ctx.need_close = False
            ctx.depth -= 1
        if toplevel:
            ctx.depth = 0


def innermost_frame(tb: Any) -> Tuple[str, str, int]:
    """(function, file, line) of a traceback's innermost frame."""
    last = None
    while tb is not None:
        last = tb
        tb = tb.tb_next
    if last is None:
        return "", "", 0
    code = last.tb_frame.f_code
    return code.co_name, code.co_filename, int(last.tb_lineno or 0)


# A LogRecord's own attributes; anything else on a record is an extra field.
_STD_RECORD_ATTRS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName", "superbased_from_machine"}


def record_extras(record: logging.LogRecord) -> Dict[str, Any]:
    """The extra fields a logger call added (``extra=``)."""
    return {k: v for k, v in vars(record).items() if k not in _STD_RECORD_ATTRS and not k.startswith("_")}


# --- where it goes and what can stop it --------------------------------------------------

# Collector states (diagnostics()["collectors"]).
STATE_OFF = "off"
STATE_ON = "on"
STATE_ADDON_MISSING = "addon_missing"
STATE_UNAVAILABLE = "unavailable"
STATE_NOT_ONLINE = "not_online"
STATE_SIGNAL_REFUSED = "signal_refused"
STATE_PAUSED = "paused"
STATE_SERVERLESS_OFF = "serverless_off"
STATES = (
    STATE_OFF,
    STATE_ON,
    STATE_ADDON_MISSING,
    STATE_UNAVAILABLE,
    STATE_NOT_ONLINE,
    STATE_SIGNAL_REFUSED,
    STATE_PAUSED,
    STATE_SERVERLESS_OFF,
)

SERVERLESS_MARKERS = ("AWS_LAMBDA_FUNCTION_NAME", "FUNCTIONS_WORKER_RUNTIME", "FUNCTION_TARGET", "VERCEL")


def serverless(env: Mapping[str, str]) -> bool:
    """A serverless runtime: one of SERVERLESS_MARKERS is set and not empty."""
    return any(_env(env, m) for m in SERVERLESS_MARKERS)


LOGS_PATH = "/v1/logs"
METRICS_PATH = "/v1/metrics"
WHOAMI_PATH = "/v1/sdk/whoami"
LOGS_QUOTA_CODE = "planea_logs_quota_exceeded"
DEFAULT_PAUSE_MS = 3600 * 1000

SIGNAL_LOGS = "logs"
SIGNAL_METRICS = "metrics"
_APP_FIELDS = {SIGNAL_LOGS: "can_send_logs", SIGNAL_METRICS: "can_send_metrics"}


def whoami_refuses(body: Any, signal: str) -> str:
    """Why whoami says ``signal`` is refused ("" when it does not): the
    key's ``app.can_send_<signal>`` or the organization's
    ``org_signals.<signal>`` is false. A missing field never refuses."""
    if not isinstance(body, Mapping):
        return ""
    app = body.get("app")
    if isinstance(app, Mapping) and app.get(_APP_FIELDS[signal]) is False:
        return f"this key may not send {signal} (whoami: app.{_APP_FIELDS[signal]} is false); give the key the {signal} signal"
    org = body.get("org_signals")
    if isinstance(org, Mapping) and org.get(signal) is False:
        return f"the organization's gateway does not accept {signal} (whoami: org_signals.{signal} is false); turn it on in Telemetry Ingest > Signal acceptance"
    return ""


# Export answers.
ANSWER_OK = "ok"
ANSWER_REFUSED = "refused"  # 403: the key or the organization refuses the signal
ANSWER_PAUSED = "paused"  # 429 planea_logs_quota_exceeded
ANSWER_PLAN = "plan"  # a plan refusal (plan-refusal-cases.json): handled as for traces
ANSWER_FAILED = "failed"


def classify_answer(signal: str, status: int, body: Any, headers: Optional[Mapping[str, Any]] = None) -> str:
    """What one logs or metrics export answer means (contract
    export_refusals), checked in order: 2xx, a plan refusal, 403, the logs
    quota 429, anything else."""
    if 200 <= status < 300:
        return ANSWER_OK
    from ._planrefusal import parse_plan_refusal

    if parse_plan_refusal(status, body, headers) is not None:
        return ANSWER_PLAN
    if status == 403:
        return ANSWER_REFUSED
    if status == 429 and signal == SIGNAL_LOGS and error_code(body) == LOGS_QUOTA_CODE:
        return ANSWER_PAUSED
    return ANSWER_FAILED


def _json_body(body: Any) -> Any:
    if isinstance(body, (bytes, bytearray)):
        try:
            return json.loads(bytes(body).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
    if isinstance(body, str):
        try:
            return json.loads(body)
        except ValueError:
            return None
    return body


def error_code(body: Any) -> str:
    obj = _json_body(body)
    if isinstance(obj, Mapping) and isinstance(obj.get("error"), str):
        return str(obj["error"])
    return ""


def _header(headers: Optional[Mapping[str, Any]], name: str) -> str:
    for k, v in (headers or {}).items():
        if str(k).lower() == name.lower():
            return str(v).strip()
    return ""


def parse_rfc3339(value: str) -> Optional[datetime]:
    v = value.strip()
    if not v:
        return None
    if v.endswith(("Z", "z")):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def pause_ms(headers: Optional[Mapping[str, Any]], body: Any, now: datetime) -> int:
    """How long logs pause after the logs quota 429: ``Retry-After``
    (seconds or an HTTP date), else the body's ``quota.resets_at``, else one
    hour. A value in the past or zero falls through to the next rung."""
    ra = _header(headers, "Retry-After")
    if ra:
        secs = _digits(ra)
        if secs is not None and secs > 0:
            return secs * 1000
        try:
            when = email.utils.parsedate_to_datetime(ra)
        except (TypeError, ValueError, IndexError):
            when = None
        if when is not None:
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            ms = int((when - now).total_seconds() * 1000)
            if ms > 0:
                return ms
    obj = _json_body(body)
    quota = obj.get("quota") if isinstance(obj, Mapping) else None
    if isinstance(quota, Mapping) and isinstance(quota.get("resets_at"), str):
        when = parse_rfc3339(quota["resets_at"])
        if when is not None:
            ms = int((when - now).total_seconds() * 1000)
            if ms > 0:
                return ms
    return DEFAULT_PAUSE_MS


# Resource attributes a log or metric resource never carries: a command line
# can carry secrets (contract runtime_metrics).
FORBIDDEN_RESOURCE_ATTRIBUTES = frozenset(
    {"process.command", "process.command_line", "process.command_args", "process.executable.path", "process.owner"}
)
INSTANCE_ATTRIBUTE = "service.instance.id"


def collector_resource(trace_resource: Mapping[str, Any], instance_id: str) -> Dict[str, Any]:
    """The logs and metrics resource: the trace resource without the
    forbidden attributes, plus ``service.instance.id`` unless the app set one."""
    out = {k: v for k, v in trace_resource.items() if k not in FORBIDDEN_RESOURCE_ATTRIBUTES}
    if not out.get(INSTANCE_ATTRIBUTE):
        out[INSTANCE_ATTRIBUTE] = instance_id
    return out


def fork_resource(parent: Mapping[str, Any], trace_id_now: Optional[str], instance_id: str) -> Dict[str, Any]:
    """A forked child's logs and metrics resource. Two processes must never
    share an instance id: the server would add their cumulative series
    together. ``trace_id_now`` is the id the tracer provider gives this
    process (recent OpenTelemetry releases give each forked child a new one);
    the child takes it, so spans, logs and metrics keep one id. Else, or when
    it is still the parent's, the child takes ``instance_id``."""
    out = dict(parent)
    ok = trace_id_now and trace_id_now != parent.get(INSTANCE_ATTRIBUTE)
    out[INSTANCE_ATTRIBUTE] = trace_id_now if ok else instance_id
    return out


# The add-on (contract addon): what installs it, and when metrics need it.
ADDON_PACKAGE = "superbased-sdk[apm]"
ADDON_INSTALL = 'pip install "superbased-sdk[apm]"'
MIN_PYTHON_FOR_METRICS = (3, 10)


# The diagnostics keys this module's runtime adds (contract diagnostics).
DIAGNOSTICS_KEYS = (
    "logs",
    "logs_source",
    "log_floor",
    "metrics",
    "metrics_source",
    "collectors",
    "logs_exported",
    "logs_dropped",
    "logs_failed_exports",
    "metrics_exports",
    "metrics_failed_exports",
    "mask_errors",
)


@dataclass(frozen=True)
class Runtime:
    """What decides a collector's state at init, besides the options:
    ``online`` (an online leg with a gateway and a credential), whether this
    is a serverless runtime (SERVERLESS_MARKERS), whether the metrics add-on
    imports and whether the Python is new enough for it."""

    online: bool = True
    serverless: bool = False
    addon: bool = True
    python_ok: bool = True


# The metrics rules, walked top-down; the first that matches decides.
_METRICS_RULES: Tuple[Tuple[Callable[[CollectorOptions, Runtime], bool], str], ...] = (
    (lambda o, r: not r.online, STATE_NOT_ONLINE),
    (lambda o, r: o.metrics_source == SOURCE_ENV and r.serverless, STATE_SERVERLESS_OFF),
    (lambda o, r: not r.python_ok, STATE_UNAVAILABLE),
    (lambda o, r: not r.addon, STATE_ADDON_MISSING),
)

NOTE_NOT_ONLINE = (
    "logs and runtime metrics go only to the organization's gateway; this destination has no online leg with a "
    "gateway and a credential, so none are sent"
)
NOTE_SERVERLESS = (
    "runtime metrics (SUPERBASED_METRICS) stay off on a serverless runtime; pass metrics='runtime' to init() to turn them on"
)
NOTE_UNAVAILABLE = "runtime metrics need Python 3.10 or later; they are off"
NOTE_ADDON = "runtime metrics need the apm add-on: " + ADDON_INSTALL


def start_states(opts: CollectorOptions, rt: Runtime) -> Tuple[str, str, Tuple[str, ...]]:
    """(logs state, metrics state, notes) at init, before whoami answers.
    The exceptions collector follows the logs state (they share the logs
    pipeline). Python logs need no add-on."""
    notes: List[str] = []
    logs = STATE_OFF if opts.logs == OFF else (STATE_ON if rt.online else STATE_NOT_ONLINE)
    metrics = STATE_OFF
    if opts.metrics != OFF:
        metrics = STATE_ON
        for match, state in _METRICS_RULES:
            if match(opts, rt):
                metrics = state
                break
    if STATE_NOT_ONLINE in (logs, metrics):
        notes.append(NOTE_NOT_ONLINE)
    notes += {STATE_SERVERLESS_OFF: [NOTE_SERVERLESS], STATE_UNAVAILABLE: [NOTE_UNAVAILABLE], STATE_ADDON_MISSING: [NOTE_ADDON]}.get(metrics, [])
    return logs, metrics, tuple(notes)
