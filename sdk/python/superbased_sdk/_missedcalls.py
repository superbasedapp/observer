"""Model calls the SDK did not instrument, made loud (decision L-455).

The SDK records a model call only through an instrumentor that patched the
provider client (``_instrument``). Every way that fails used to be silent:
the trace showed only the HTTP span of the request (an httpx or requests
span to ``api.openai.com``) and read "no model calls", 0 tokens, model "-".
This module says so instead, twice:

- at ``init()``: a provider client the app has installed whose
  instrumentation is not installed, skipped or failed is one WARNING on the
  ``superbased_sdk`` logger and a line in ``diagnostics()["instrument_notes"]``;
- while the app runs: an HTTP client span to a known provider host whose
  ancestors reach a root with no model span on the way is counted
  (``diagnostics()["uninstrumented_model_calls"]``) and warned about once per
  provider, with the fix for the target's status. A parent the SDK cannot see
  (ended, evicted, remote) is never counted as a miss; a model span that
  already ended still covers its calls.

It never records the call itself (our own provider instrumentation is
deferred past 1.48.0 by ruling) and never invents a model or tokens. One
table, ``PROVIDERS``: the server's twin is internal/genaiattr's
providerHosts, the TypeScript SDK's is src/missedcalls.ts.
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from . import _instrument

LOG = logging.getLogger("superbased_sdk")


@dataclass(frozen=True)
class ProviderRow:
    """One model provider: its client module, the instrument target that
    patches it, and its API host (exact, or by prefix and suffix)."""

    provider: str  # the gen_ai.provider.name value (the server's provider_call)
    target: str
    module: str  # the provider client's import name
    host_text: str
    exact: str = ""
    prefix: str = ""
    suffix: str = ""
    # Whether init() warns when the client is installed but not instrumented.
    # boto3 is a general AWS client, so its presence says nothing about Bedrock.
    warn_at_init: bool = True


PROVIDERS: Tuple[ProviderRow, ...] = (
    ProviderRow("openai", "openai", "openai", "api.openai.com", exact="api.openai.com"),
    ProviderRow("anthropic", "anthropic", "anthropic", "api.anthropic.com", exact="api.anthropic.com"),
    ProviderRow(
        "gcp.gemini",
        "gemini",
        "google.genai",
        "generativelanguage.googleapis.com",
        exact="generativelanguage.googleapis.com",
    ),
    ProviderRow(
        "aws.bedrock",
        "bedrock",
        "boto3",
        "bedrock-runtime.<region>.amazonaws.com",
        prefix="bedrock-runtime.",
        suffix=".amazonaws.com",
        warn_at_init=False,
    ),
)


def provider_of_host(host: str) -> Optional[ProviderRow]:
    """The provider row a host belongs to (case-insensitive; a port or a
    trailing dot ignored), else None."""
    h = str(host or "").strip().lower().rstrip(".")
    colon = h.rfind(":")
    if colon >= 0 and "]" not in h[colon:]:
        h = h[:colon]
    if not h:
        return None
    for r in PROVIDERS:
        if r.exact and h == r.exact:
            return r
        if r.prefix and h.startswith(r.prefix) and h.endswith(r.suffix):
            return r
    return None


def host_of(value: str) -> str:
    """The host of a URL or a bare host value (scheme, userinfo, path, query
    and port are stripped by provider_of_host's port rule)."""
    s = str(value or "").strip()
    i = s.find("://")
    if i >= 0:
        s = s[i + 3 :]
    for sep in "/?#":
        j = s.find(sep)
        if j >= 0:
            s = s[:j]
    at = s.rfind("@")
    return s[at + 1 :] if at >= 0 else s


# The attributes an HTTP client span carries its target in, most specific
# first (the server reads the same).
URL_KEYS = ("url.full", "http.url", "server.address", "net.peer.name", "http.host", "url.domain")


def provider_of_call(name: str, attrs: Mapping[str, Any]) -> Optional[ProviderRow]:
    """The provider an HTTP client span called, from its URL or host
    attributes, else a URL in its name; None when none."""
    for k in URL_KEYS:
        v = attrs.get(k)
        if isinstance(v, str) and v:
            r = provider_of_host(host_of(v))
            if r is not None:
                return r
    for f in str(name or "").split():
        if "://" in f:
            return provider_of_host(host_of(f))
    return None


@dataclass(frozen=True)
class KindRule:
    """One explicit-kind rule of the model-span table: the attribute that
    carries a kind, how its value is normalized, and whether each known value
    is a model kind. A known value decides; an unknown one falls through."""

    key: str
    norm: Callable[[str], str]
    model: Mapping[str, bool]


def _upper(v: str) -> str:
    return v.strip().upper()


def _lower(v: str) -> str:
    return v.strip().lower()


def _exact(v: str) -> str:
    return v


# THE model-span table, walked top-down: the server's span-kind precedence
# (internal/orgserver/gateway mapKind, the machine's internal/obs/ingest
# mapKind), where a model span is one whose kind is llm or embedding
# (genaiattr.IsModelKind). An explicit kind wins over a model attribute: a
# CHAIN span that carries llm.model_name is not a model span. The TypeScript
# SDK's twin is src/missedcalls.ts's MODEL_SPAN_RULES.
MODEL_SPAN_RULES: Tuple[KindRule, ...] = (
    KindRule(
        "openinference.span.kind",
        _upper,
        {
            "LLM": True,
            "EMBEDDING": True,
            "TOOL": False,
            "CHAIN": False,
            "AGENT": False,
            "GUARDRAIL": False,
            "EVALUATOR": False,
            "RETRIEVER": False,
            "RERANKER": False,
        },
    ),
    KindRule(
        "gen_ai.operation.name",
        _exact,
        {
            "chat": True,
            "text_completion": True,
            "generate_content": True,
            "embeddings": True,
            "retrieval": False,
            "invoke_agent": False,
            "create_agent": False,
            "execute_tool": False,
        },
    ),
    KindRule(
        "langfuse.observation.type",
        _lower,
        {
            "generation": True,
            "embedding": True,
            "agent": False,
            "tool": False,
            "chain": False,
            "retriever": False,
            "evaluator": False,
            "guardrail": False,
        },
    ),
    KindRule("traceloop.span.kind", _lower, {"agent": False, "tool": False, "workflow": False, "task": False}),
    KindRule("llm.request.type", _lower, {"chat": True, "completion": True, "embedding": True}),
)

# The model attributes that make a span with no explicit kind a model span
# (genaiattr's FieldModel keys).
MODEL_KEYS: Tuple[str, ...] = (
    "gen_ai.response.model",
    "gen_ai.request.model",
    "llm.model_name",
    "llm.response.model_name",
    "llm.request.model_name",
    "embedding.model_name",
    "langfuse.observation.model.name",
    "llm.model",
    "model",
)


def is_model_span(attrs: Mapping[str, Any]) -> bool:
    """Whether a span's attributes make it a model span (``MODEL_SPAN_RULES``,
    then ``MODEL_KEYS``)."""
    for rule in MODEL_SPAN_RULES:
        v = attrs.get(rule.key)
        if not isinstance(v, str):
            continue
        k = rule.norm(v)
        if k in rule.model:
            return rule.model[k]
    return any(isinstance(attrs.get(k), str) and attrs.get(k) for k in MODEL_KEYS)


# --- the fix, by the target's instrument status ------------------------------------


def _extra(target: str) -> str:
    t = _instrument._BY_NAME.get(target)  # noqa: SLF001
    return t.extra if t is not None else target


# The status rule table, walked top-down: (match, fix). A status not listed
# (off, not named, auto_excluded) falls to call_fix's last sentence.
_STATUS_FIX: Tuple[Tuple[Callable[[str], bool], Callable[[ProviderRow], str]], ...] = (
    (
        lambda st: st in (_instrument.NOT_INSTALLED, _instrument.SKIPPED_NOT_INSTALLED),
        lambda r: f'its instrumentation is not installed: pip install "superbased-sdk[{_extra(r.target)}]"',
    ),
    (
        lambda st: st == _instrument.SKIPPED_HOST_PROVIDER,
        lambda r: (
            "the app registered its own OpenTelemetry provider (for example opentelemetry-instrument "
            f'or logfire), so init() instrumented nothing: call superbased_sdk.instrument(["{r.target}"]) '
            f'after it, or init(instrument=["{r.target}"])'
        ),
    ),
    (lambda st: st.startswith("error:"), lambda r: "instrumenting it failed"),
    (
        lambda st: st == _instrument.PENDING,
        lambda r: (
            f"its instrumentation waits for the first `import {r.module}`, and this call did not come "
            f'from that module: call superbased_sdk.instrument(["{r.target}"]) after importing it'
        ),
    ),
    (
        lambda st: st in (_instrument.INSTRUMENTED, _instrument.ALREADY),
        lambda r: (
            f"the call did not go through the instrumented {r.module} client (a direct httpx or requests "
            "call): use the client, or wrap the call in llm_span() and report its usage with set_usage()"
        ),
    ),
)

_WARN_AT_INIT = (
    lambda st: st in (_instrument.NOT_INSTALLED, _instrument.SKIPPED_NOT_INSTALLED, _instrument.SKIPPED_HOST_PROVIDER)
    or st.startswith("error:")
)


def _fix_for(r: ProviderRow, st: str) -> Optional[str]:
    for match, fix in _STATUS_FIX:
        if match(st):
            return fix(r)
    return None


def call_fix(r: ProviderRow, st: Optional[str], client_installed: bool = True) -> str:
    """The fix for a call seen to ``r``'s host while its target is in status
    ``st``; ``client_installed`` False means the app has no provider client,
    so it called the API directly, which no instrumentation records."""
    if not client_installed:
        return (
            f"the app calls the API without the {r.module} client (a direct httpx or requests call), "
            "which no instrumentation records: use the client with its instrumentation, or wrap the "
            "call in llm_span() and report its usage with set_usage()"
        )
    if st:
        fix = _fix_for(r, st)
        if fix is not None:
            return fix
    return (
        f"the {r.target} instrumentation is not on (init's instrument setting is off or does not name it): "
        f'init(instrument=["{r.target}"]) or superbased_sdk.instrument(["{r.target}"])'
    )


def init_report(statuses: Mapping[str, str], installed: Callable[[str], bool]) -> Tuple[List[str], List[str]]:
    """What init() reports for provider clients the app has installed but did
    not get instrumented: (warnings, notes). A certain miss is a warning; a
    target still waiting for its first import is a note. Pure over its
    inputs: ``statuses`` is the auto step's result, ``installed`` says
    whether a module can be imported."""
    warnings: List[str] = []
    notes: List[str] = []
    for r in PROVIDERS:
        st = statuses.get(r.target)
        if not st or st in (_instrument.INSTRUMENTED, _instrument.ALREADY) or not installed(r.module):
            continue
        fix = _fix_for(r, st)
        if fix is None:
            continue
        if _WARN_AT_INIT(st) and r.warn_at_init:
            warnings.append(
                f"{r.module} is installed but its calls are not recorded as model calls "
                f"(no model, tokens or cost) because {fix}"
            )
        elif st == _instrument.PENDING:
            notes.append(f"{r.module} is not instrumented yet ({st}); it is on its first import")
    return warnings, notes


# --- state, read by diagnostics() --------------------------------------------------

_lock = threading.Lock()
_calls: Dict[str, int] = {}
_notes: List[str] = []
_warned: set = set()
_init_notes: List[str] = []
_init_warned: set = set()  # each init warning is logged once per process
_installed_at_init: set = set()  # provider client modules installed when init() looked
# Spans started and not yet ended, by span id: (parent id, the span). Bounded,
# so a span that never ends cannot grow it forever.
_live: "OrderedDict[int, Tuple[int, Any]]" = OrderedDict()
_MAX_LIVE = 10_000
# Model spans that already ended, by span id, oldest first (bounded). A
# provider call that ends after its model span (a streamed body read after the
# call returned) is still covered by it.
_ended_model: "OrderedDict[int, None]" = OrderedDict()
_MAX_ENDED_MODEL = 1_000


def note_init(statuses: Mapping[str, str]) -> None:
    """init()'s report: warnings on the logger and in the notes. A target
    still waiting for its first import is a note snapshot() keeps current."""
    installed = {r.module for r in PROVIDERS if _instrument.findable(r.module)}
    warnings, _ = init_report(statuses, installed.__contains__)
    with _lock:
        _installed_at_init.clear()
        _installed_at_init.update(installed)
        _init_notes[:] = warnings
        fresh = [w for w in warnings if w not in _init_warned]
        _init_warned.update(fresh)
    for w in fresh:
        LOG.warning("superbased_sdk: %s", w)


def _span_id(ctx: Any) -> int:
    return int(getattr(ctx, "span_id", 0) or 0)


def watch_start(span: Any) -> None:
    """The span processor's on_start half: remember the live span. Never raises."""
    try:
        sid = _span_id(span.get_span_context())
        parent = _span_id(getattr(span, "parent", None))
        with _lock:
            if len(_live) >= _MAX_LIVE:
                _live.popitem(last=False)
            _live[sid] = (parent, span)
    except Exception:  # noqa: BLE001
        pass


# What the ancestor walk of a provider call found: a model span, a root span
# with no model span on the way, or a parent it cannot see (one that already
# ended, one evicted from the live map, or a remote parent), which is never
# counted as a miss.
COVERED, MISSED, UNKNOWN = "covered", "missed", "unknown"


def _coverage(sid: int, parent: int) -> str:
    """The ancestor walk from the parent of the provider call ``sid``."""
    seen = {sid}
    p = parent
    while True:
        if not p:
            return MISSED  # reached a root with no model span on the way
        if p in seen:
            return UNKNOWN  # a cycle
        seen.add(p)
        with _lock:
            if p in _ended_model:
                return COVERED
            entry = _live.get(p)
        if entry is None:
            return UNKNOWN
        parent_of, live_span = entry
        if is_model_span(dict(getattr(live_span, "attributes", None) or {})):
            return COVERED  # the instrumented call's own HTTP span
        p = parent_of


def watch_end(
    span: Any,
    warn: Optional[Callable[[str], None]] = None,
    installed: Callable[[str], bool] = _instrument.findable,
) -> None:
    """The span processor's on_end half: a span that called a provider's host
    and whose ancestor walk reaches a root with no model span on the way is
    counted, and warned about once per provider. A parent the walk cannot see
    is not a miss. Never raises."""
    try:
        from opentelemetry.trace import SpanKind

        sid = _span_id(span.get_span_context())
        with _lock:
            _live.pop(sid, None)
        attrs = dict(getattr(span, "attributes", None) or {})
        if is_model_span(attrs):
            with _lock:
                if len(_ended_model) >= _MAX_ENDED_MODEL:
                    _ended_model.popitem(last=False)
                _ended_model[sid] = None
            return
        if getattr(span, "kind", None) == SpanKind.SERVER:
            return
        r = provider_of_call(getattr(span, "name", "") or "", attrs)
        if r is None:
            return
        if _coverage(sid, _span_id(getattr(span, "parent", None))) != MISSED:
            return
        with _lock:
            _calls[r.provider] = _calls.get(r.provider, 0) + 1
            if r.provider in _warned:
                return
            _warned.add(r.provider)
        st = _instrument.report().get(r.target)
        line = (
            f"a call to {r.host_text} was seen with no model span, so it is not recorded as a model "
            f"call (no model, tokens or cost): {call_fix(r, st, installed(r.module))}"
        )
        with _lock:
            _notes.append(line)
        if warn is not None:
            warn(line)
        else:
            LOG.warning("superbased_sdk: %s", line)
    except Exception:  # noqa: BLE001
        pass


def snapshot() -> Dict[str, Any]:
    """diagnostics()'s keys: ``uninstrumented_model_calls`` (per provider)
    and ``instrument_notes`` (init's report and each provider's first call)."""
    with _lock:
        installed = set(_installed_at_init)
    _, pending = init_report(_instrument.report(), installed.__contains__)
    with _lock:
        return {
            "uninstrumented_model_calls": dict(_calls),
            "instrument_notes": list(_init_notes) + pending + list(_notes),
        }


def _reset_for_tests() -> None:
    with _lock:
        _calls.clear()
        _notes.clear()
        _warned.clear()
        _init_notes.clear()
        _init_warned.clear()
        _installed_at_init.clear()
        _live.clear()
        _ended_model.clear()
