"""``admit()``: the input-admission pre-flight check. Standard library only.

Never raises into the host. Any failure (transport, timeout, HTTP error, a body
that is not a JSON object, a field of the wrong type) yields a degraded
Verdict that admits (fail open, the default) or denies (``fail_closed=True``).
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import _destination as _dest
from . import _http, _planrefusal, _seam

# This machine's admission check before init() has asked the machine (a route
# of its local dashboard). After init the edge route goes where discovery
# said, and calls nothing when no dashboard answers (a node started with
# --no-dashboard): admission-route-cases.json machine_admission.
DEFAULT_ADMISSION_ENDPOINT = "http://127.0.0.1:8081/api/obs/admission/check"
SDK_ADMIT_PATH = "/v1/sdk/admit"

# The client waits longer than the server's judge budget (10 s) so it does not
# fail open on a request the server would still decide. A server that
# advertises a recommended timeout (the ``recommended_client_timeout_ms`` body
# field or the ``X-SBO-Recommended-Timeout-Ms`` header, sent by both the org
# SDK control API and the local node) overrides this for later calls.
DEFAULT_ADMIT_TIMEOUT = 12.0

# The advertised-timeout names, canonical first. The second of each pair is
# the pre-release spelling, still read so an older server keeps working.
TIMEOUT_HEADERS = ("X-SBO-Recommended-Timeout-Ms", "X-Superbased-Admit-Timeout-Ms")
TIMEOUT_FIELDS = ("recommended_client_timeout_ms", "recommended_timeout_ms")

# Client-side degraded reasons (``Verdict.degraded``). The server may send its
# own values (for example a judge outage); those pass through unchanged.
UNAVAILABLE = "admission-unavailable"  # 403 / 404: admission off or not permitted
TIMEOUT = "client-timeout"
TRANSPORT = "client-transport"
HTTP_ERROR = "client-http-error"
BAD_RESPONSE = "client-bad-response"
# The organization answered with mode "off": it has no admission policy, so
# it made no decision (live finding L-05, ruling D29). Under destination both
# the SDK then asks this machine; otherwise the verdict is degraded.
ADMISSION_OFF = "admission-off"

_advertised_lock = threading.Lock()
_advertised: Dict[str, float] = {}


def _str(d: Mapping[str, Any], key: str) -> str:
    v = d.get(key)
    return v if isinstance(v, str) else ""


def _int(d: Mapping[str, Any], key: str) -> int:
    v = d.get(key)
    if isinstance(v, bool):
        return 0
    if isinstance(v, (int, float)):
        return int(v)
    return 0


class Verdict:
    """The result of an ``admit()`` check.

    ``allowed`` is what the app should honour. In ``observe`` mode the server
    always returns ``allowed=True`` and records the shadow verdict; in
    ``enforce`` mode it returns the real decision (``ask``/``deny`` give
    ``allowed=False``; ``flag`` still admits). ``enforce_decision`` previews
    what enforce mode would decide.

    ``degraded`` is empty for a clean decision. A client-side failure sets it
    to one of ``admission-unavailable`` (HTTP 403/404), ``client-timeout``,
    ``client-transport``, ``client-http-error`` or ``client-bad-response``;
    ``http_status`` and ``error`` carry the detail. ``verdict_id`` is the
    server's id for the recorded verdict, when it returns one.
    ``plan_refusal`` is set when the org's plan refused the check (a
    ``PlanRefusalError``: its message and ``upgrade_url`` say why and where
    to fix it); the verdict is degraded as for any other refusal.

    App approvals (lane W3-APPROVALS), each "" (or 0) when the answer lacks
    it, as every answer from a server without app approvals does: ``code``
    (``approval_required`` on a deferred ask, ``approval_already_used`` on a
    second use), ``approval_id``, ``approval_status`` (``pending``,
    ``approved``, ``denied``, ``expired``, ``consumed``, ``invalidated``, or
    ``unavailable`` when the org could not park it and answered the ask as
    without defer), ``retry_after_ms`` (when to poll again) and
    ``expires_at`` (RFC 3339).
    """

    __slots__ = (
        "allowed",
        "decision",
        "severity",
        "criterion",
        "reason",
        "mode",
        "judge_used",
        "degraded",
        "enforce_decision",
        "latency_ms",
        "verdict_id",
        "http_status",
        "error",
        "plan_refusal",
        # W3-APPROVALS
        "code",
        "approval_id",
        "approval_status",
        "retry_after_ms",
        "expires_at",
    )

    def __init__(self, data: Optional[Mapping[str, Any]] = None, **overrides: Any) -> None:
        d: Mapping[str, Any] = data if isinstance(data, Mapping) else {}
        allowed = d.get("allowed", True)
        self.allowed: bool = allowed if isinstance(allowed, bool) else False
        self.decision: str = _str(d, "decision") or ("allow" if self.allowed else "deny")
        self.severity: str = _str(d, "severity")
        self.criterion: str = _str(d, "criterion")
        self.reason: str = _str(d, "reason")
        self.mode: str = _str(d, "mode")
        ju = d.get("judge_used")
        self.judge_used: bool = ju if isinstance(ju, bool) else False
        self.degraded: str = _str(d, "degraded")
        self.enforce_decision: str = _str(d, "enforce_decision")
        self.latency_ms: int = _int(d, "latency_ms")
        vid = d.get("verdict_id", d.get("id"))
        self.verdict_id: str = str(vid) if isinstance(vid, (str, int)) and not isinstance(vid, bool) else ""
        self.http_status: int = 0
        self.error: str = ""
        self.plan_refusal: Optional[_planrefusal.PlanRefusalError] = None
        self.code: str = _str(d, "code")
        self.approval_id: str = _str(d, "approval_id")
        self.approval_status: str = _str(d, "approval_status")
        self.retry_after_ms: int = _int(d, "retry_after_ms")
        self.expires_at: str = _str(d, "expires_at")
        for k, v in overrides.items():
            setattr(self, k, v)

    def to_dict(self) -> Dict[str, Any]:
        out = {k: getattr(self, k) for k in self.__slots__}
        out["plan_refusal"] = self.plan_refusal.to_dict() if self.plan_refusal is not None else None
        return out

    def __repr__(self) -> str:
        return (
            f"Verdict(allowed={self.allowed}, decision={self.decision!r}, "
            f"enforce_decision={self.enforce_decision!r}, degraded={self.degraded!r}, "
            f"reason={self.reason!r})"
        )


def _degraded(
    cause: str,
    *,
    fail_closed: bool,
    http_status: int = 0,
    error: str = "",
    started: float,
    plan_refusal: Optional["_planrefusal.PlanRefusalError"] = None,
) -> Verdict:
    return Verdict(
        None,
        allowed=not fail_closed,
        decision="deny" if fail_closed else "allow",
        reason="admission check unavailable" if fail_closed else "",
        degraded=cause,
        http_status=http_status,
        error=error[:300],
        latency_ms=int((time.monotonic() - started) * 1000),
        plan_refusal=plan_refusal,
    )


# --- saying so when admit() could not decide (review E-39) -------------------------
#
# admit() fails open (the contract), but never silently: every degraded
# verdict is counted for diagnostics(), and one WARNING per cause per minute
# names the cause and the fix. TypeScript does the same (console.warn).

LOG = logging.getLogger("superbased_sdk")
DEGRADED_LOG_INTERVAL = 60.0

# (cause, lowest status, highest status, what to fix, where): the first
# matching row wins; a 0..999 range matches any status; where is "machine"
# (the check went to a machine's admission path), "" for any address.
# TypeScript has the same table.
_FIXES: Tuple[Tuple[str, int, int, str, str], ...] = (
    (
        UNAVAILABLE,
        404,
        404,
        "this machine has no admission check: update Observer (a current machine answers allow while no admission policy is set), or turn admission on",
        "machine",
    ),
    (UNAVAILABLE, 0, 0, _dest.MACHINE_ADMISSION_FIX, ""),
    (HTTP_ERROR, 300, 399, "the address redirects, and admit() never follows a redirect (the key must not move hosts): use the final URL", ""),
    (HTTP_ERROR, 401, 401, "the SDK key was refused: check api_key / SUPERBASED_API_KEY, or sign in again", ""),
    (UNAVAILABLE, 403, 403, "the key may not run admission checks, or admission is off for this app", ""),
    (UNAVAILABLE, 404, 404, "no admission check at this address: point org_url / SUPERBASED_ORG_URL at the AI Apps gateway (not the dashboard), or turn admission on", ""),
    (HTTP_ERROR, 429, 429, "the server is rate limiting admission checks", ""),
    (HTTP_ERROR, 0, 999, "the admission server answered with an error", ""),
    (TIMEOUT, 0, 999, "no answer within the timeout: raise timeout=, or check the server", ""),
    (TRANSPORT, 0, 999, _dest.MACHINE_TRANSPORT_FIX, "machine"),
    (TRANSPORT, 0, 999, "nothing answered at this address: check the URL and that Observer is running", ""),
    (BAD_RESPONSE, 0, 999, "the address did not answer like an admission check: check the URL", ""),
    (_seam.ROUTE_NOT_CONFIGURED, 0, 999, "no admission route is set, so nothing was checked: run superbased-sdk setup, or set SUPERBASED_ADMISSION_ROUTE (in-sdk, org, edge or both); see " + _seam.DOCS_ROUTE, ""),
    (ADMISSION_OFF, 0, 999, "your organization has no admission policy for AI Apps (mode off): ask an admin to turn admission on, or use destination both so this machine's policy applies", ""),
)


def _where(url: str) -> str:
    """scheme://host[:port]/path of a URL: no user info, no query."""
    try:
        from urllib.parse import urlsplit

        u = urlsplit(url)
        host = u.hostname or ""
        if u.port:
            host = f"{host}:{u.port}"
        return f"{u.scheme}://{host}{u.path}"
    except Exception:  # noqa: BLE001
        return "the admission address"


def degraded_fix(cause: str, status: int, url: str = "") -> str:
    """What to fix for a degraded verdict ("" for a server-side reason). url
    is the address the check went to: a machine's admission path selects the
    machine's rows."""
    machine = _is_machine_admission(url)
    for c, lo, hi, fix, where in _FIXES:
        if c == cause and lo <= status <= hi and (not where or (where == "machine") == machine):
            return fix
    return ""


def _is_machine_admission(url: str) -> bool:
    """Whether url is a machine's admission check (its path)."""
    try:
        from urllib.parse import urlsplit

        from ._destination import ADMISSION_PATH

        return urlsplit(url).path.rstrip("/").endswith(ADMISSION_PATH)
    except Exception:  # noqa: BLE001
        return False


# The server's own words on a refusal (AE-2; contract admit_degraded): the
# /v1/sdk error envelope's error, message, next and link, each cleaned and
# cut to its limit, with the key the request carried replaced by [key].
SERVER_FIELD_LIMITS: Tuple[Tuple[str, int], ...] = (("error", 64), ("message", 300), ("next", 300), ("link", 200))
_SPACES = re.compile(" +")


def _clean_server_text(text: str, key: str, limit: int) -> str:
    if key:
        text = text.replace(key, "[key]")
    text = "".join(" " if ord(c) < 0x20 or ord(c) == 0x7F else c for c in text)
    return _SPACES.sub(" ", text).strip(" ")[:limit]


def server_said(raw: bytes, key: str = "") -> Optional[Dict[str, str]]:
    """The server's error envelope in a refusal body, cleaned, or None when
    the body is not a JSON object with a string ``error``."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001 - any unreadable body has no guidance
        return None
    if not isinstance(data, dict) or not isinstance(data.get("error"), str):
        return None
    out = {name: _clean_server_text(data[name], key, limit) if isinstance(data.get(name), str) else "" for name, limit in SERVER_FIELD_LIMITS}
    return out if out["error"] else None


def server_fix(own: str, said: Mapping[str, str]) -> str:
    """The fix a warning names when the server said why: its next step (and
    link), else the SDK's own fix followed by the server's code and message."""
    if said["next"]:
        return f"the server said {said['error']}: {said['next']}" + (f" (see {said['link']})" if said["link"] else "")
    told = said["error"] + (f": {said['message']}" if said["message"] else "")
    return (own + " " if own else "") + f"(the server said {told})"


class _AdmitStats:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.degraded = 0
        self.last_error = ""
        self.last_error_at = 0.0
        self.logged_at: Dict[str, float] = {}


STATS = _AdmitStats()


def note_degraded(v: Verdict, url: str, said: Optional[Mapping[str, str]] = None) -> None:
    """Count a degraded verdict and warn once a minute per cause. said is
    the server's own words (server_said), which replace the SDK's guess."""
    try:
        status = v.http_status if isinstance(v.http_status, int) else 0
        detail = f"HTTP {status}" if status else (v.error or v.degraded)
        fix = degraded_fix(v.degraded, status, url)
        refusal = v.plan_refusal
        if refusal is not None:
            # The org's plan refused it: its own words and where to fix it.
            fix = f"{' '.join(refusal.message.split())} (upgrade: {refusal.upgrade_url})"
            _planrefusal.note(refusal)
        elif said:
            fix = server_fix(fix, said)
        verdict = "denied (fail_closed)" if not v.allowed else "admitted (fail open)"
        where = f" from {_where(url)}" if url else ""
        msg = f"admit() got no decision{where} ({v.degraded}: {detail}); the message was {verdict}" + (f". Fix: {fix}" if fix else "")
        key = f"{v.degraded}:{status}:{said['error'] if said else ''}"
        now = time.time()
        with STATS.lock:
            STATS.degraded += 1
            STATS.last_error = msg[:1000]
            STATS.last_error_at = now
            last = STATS.logged_at.get(key, 0.0)
            due = now - last >= DEGRADED_LOG_INTERVAL
            if due:
                STATS.logged_at[key] = now
        if due:
            LOG.warning("superbased_sdk: %s", msg)
    except Exception:  # noqa: BLE001 - reporting never breaks admit()
        pass


def snapshot() -> Dict[str, Any]:
    with STATS.lock:
        return {
            "admission_degraded": STATS.degraded,
            "admission_last_error": STATS.last_error,
            "admission_last_error_at": STATS.last_error_at,
        }


# Where the admit URL came from decides whether a credential may ride along.
# PLAN_ORG is the org chosen by init()'s destination (online or both), the
# one origin whose "admission off" answer may fall back to the machine.
ORG, PLAN_ORG, EXPLICIT, MACHINE = "org", "plan-org", "explicit", "machine"


def _resolve_url(endpoint: Optional[str], org_url: Optional[str], env: Mapping[str, str]) -> Tuple[str, str, str]:
    """(url, origin, init key): explicit ``endpoint``, ``org_url`` +
    /v1/sdk/admit, ``$SUPERBASED_ADMISSION_ENDPOINT``, then the destination
    plan of ``init()`` (contract destination.md section 8: the org when the
    destination is online or both and usable, else this machine), then
    ``$SUPERBASED_ORG_URL`` + /v1/sdk/admit, then the local machine.

    The init key is ``init()``'s credential (its ``api_key``, the env, or the
    machine's credential file), "" before init. The caller sends it only to
    an org origin or a remote explicit endpoint, as TypeScript does (review
    E-76: an explicit ``org_url`` used to drop it)."""
    from . import _plan

    plan = _plan()
    init_key = plan._key if plan is not None else ""
    if endpoint:
        return endpoint, EXPLICIT, init_key
    if org_url:
        return org_url.rstrip("/") + SDK_ADMIT_PATH, ORG, init_key
    val = (env.get("SUPERBASED_ADMISSION_ENDPOINT") or "").strip()
    if val:
        return val, EXPLICIT, init_key
    if plan is not None and plan.admit_url:
        if plan.online_enabled and plan.gateway_url and plan.admit_url.startswith(plan.gateway_url):
            return plan.admit_url, PLAN_ORG, init_key
        return plan.admit_url, MACHINE, ""
    if plan is not None and plan.machine_admit_why:
        # init() found no admission check on this machine: "" makes no call
        # until a re-ask finds one.
        return _machine_admission_url()[0], MACHINE, ""
    org = (env.get("SUPERBASED_ORG_URL") or "").strip()
    if org:
        return org.rstrip("/") + SDK_ADMIT_PATH, ORG, init_key
    return DEFAULT_ADMISSION_ENDPOINT, MACHINE, ""


def _scope_values() -> Dict[str, Any]:
    """The per-request identity in effect (propagate_attributes / identify)."""
    try:
        from ._context import get_current_attributes

        return get_current_attributes()
    except Exception:  # noqa: BLE001
        return {}


def _init_identity() -> Dict[str, str]:
    """init()'s process-wide tenant, user and session (empty before init)."""
    try:
        from . import settings

        s = settings()
        if s is None:
            return {}
        return {"tenant": s.tenant or "", "user": s.user or "", "session_id": s.session_id or ""}
    except Exception:  # noqa: BLE001
        return {}


def _advertised_timeout(url: str) -> Optional[float]:
    with _advertised_lock:
        return _advertised.get(url)


def _first_present(get: Any, names: Any) -> Any:
    """The first value ``get(name)`` returns that is not None."""
    for n in names:
        v = get(n)
        if v is not None:
            return v
    return None


def _remember_timeout(url: str, raw: Any) -> None:
    try:
        ms = float(raw)
    except (TypeError, ValueError):
        return
    if isinstance(raw, bool) or not (100 <= ms <= 120_000):
        return
    with _advertised_lock:
        _advertised[url] = ms / 1000.0


def _service_name(env: Mapping[str, str]) -> str:
    """The ``service.name`` the app's spans carry, which service-scoped
    budget caps match on: the resource of the provider holding the SDK's
    spans (init()), else of the registered provider, else the configured
    name (SUPERBASED_SERVICE_NAME, OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES,
    custom-app). OpenTelemetry's ``unknown_service`` default is no name."""
    try:
        from opentelemetry import trace

        from . import _PROVIDER

        provider = _PROVIDER if _PROVIDER is not None else trace.get_tracer_provider()
        name = (getattr(getattr(provider, "resource", None), "attributes", None) or {}).get("service.name")
        if isinstance(name, str) and name.strip() and not name.startswith("unknown_service"):
            return name.strip()
    except Exception:  # noqa: BLE001
        pass
    try:
        from ._config import resolve_service_name

        return resolve_service_name(None, env)
    except Exception:  # noqa: BLE001
        return ""


def _current_trace_id() -> str:
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx is not None and ctx.is_valid:
            return format(ctx.trace_id, "032x")
    except Exception:  # noqa: BLE001
        pass
    return ""


def _stamp_span(v: Verdict) -> None:
    """Record the verdict on the current span (if any), so the trace shows
    what admission decided and which verdict row it was."""
    try:
        from opentelemetry import trace

        sp = trace.get_current_span()
        if not sp.is_recording():
            return
        sp.set_attribute("sbo.admission.allowed", v.allowed)
        sp.set_attribute("sbo.admission.decision", v.decision)
        if v.verdict_id:
            sp.set_attribute("sbo.admission.verdict_id", v.verdict_id)
        if v.degraded:
            sp.set_attribute("sbo.admission.degraded", v.degraded)
        st = route_state()
        sp.set_attribute(_seam.ATTR_ROUTE, st.route)
        sp.set_attribute(_seam.ATTR_ROUTE_SOURCE, st.source)
        sp.set_attribute(_seam.ATTR_POLICY_VERSION, st.policy.version if st.policy is not None else 0)
    except Exception:  # noqa: BLE001
        pass


def admit(
    message: str,
    *,
    tenant: Optional[str] = None,
    user: Optional[str] = None,
    session: Optional[str] = None,
    trace_id: Optional[str] = None,
    request_id: Optional[str] = None,
    endpoint: Optional[str] = None,
    org_url: Optional[str] = None,
    api_key: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
    timeout: Optional[float] = None,
    fail_closed: Optional[bool] = None,
    tool: Optional[str] = None,
    args: Optional[Mapping[str, Any]] = None,
    run_id: Optional[str] = None,
    reviewer: Optional[str] = None,
    defer: bool = False,
    model: Optional[str] = None,
    models: Optional[Any] = None,
    provider: Optional[str] = None,
    tags: Optional[Any] = None,
) -> Verdict:
    """Check an incoming user message against the app's admission policy
    BEFORE running the agent, and get an allow/flag/ask/deny verdict::

        v = superbased_sdk.admit(user_message, model="gpt-5-nano", user="alice", session="s1")
        if not v.allowed:
            return v.reason  # or route to a human on `ask`

    Pass ``model`` (and ``models``) as the model the app is about to call: a
    policy with ``allow.models`` refuses a check that names none.

    Endpoint, first match: ``endpoint`` (a full URL); ``org_url`` +
    ``/v1/sdk/admit``; ``$SUPERBASED_ADMISSION_ENDPOINT``; the destination
    ``init()`` resolved (the org gateway when it is ``online`` or ``both`` and
    usable, else this machine); ``$SUPERBASED_ORG_URL`` + ``/v1/sdk/admit``;
    the local node (``http://127.0.0.1:8081/api/obs/admission/check``).

    Credential: ``api_key``, else ``init()``'s key or ``$SUPERBASED_API_KEY``,
    is sent as ``Authorization: Bearer`` only to an org address or a remote
    explicit endpoint (an explicit ``api_key`` also goes to a loopback one),
    never to this machine's own routes; ``headers`` adds or overrides other
    headers. Redirects are never followed.

    ``timeout`` (seconds) defaults to the server-advertised recommended
    timeout once one has been seen, else 12 s, and bounds the whole exchange
    (connect, headers and body). ``fail_closed`` (or
    ``$SUPERBASED_ADMISSION_FAIL_CLOSED=1``) denies when no decision could be
    obtained; the default admits. Never raises.

    App approvals (W3-APPROVALS): ``tool``, ``args`` (a JSON object),
    ``run_id``, ``reviewer`` (a member id or email on the org's reviewer
    list) and ``defer=True`` go to the organization's admit route only,
    never to a machine's admission check, and an option left unset is not
    sent. With ``defer=True`` and the org's app approvals on, an ``ask``
    answers ``allowed=False``, ``code="approval_required"`` and an
    ``approval_id``: wait with ``wait_for_approval``, then redeem the
    decision once with ``consume_approval``.
    """
    started = time.monotonic()
    # Resolve fail-closed before any other work, so the last-resort handler
    # below honours the option and the environment (review FR-S02).
    closed = _resolve_fail_closed(fail_closed)
    try:
        return _admit(
            message,
            tenant=tenant,
            user=user,
            session=session,
            trace_id=trace_id,
            request_id=request_id,
            endpoint=endpoint,
            org_url=org_url,
            api_key=api_key,
            headers=headers,
            timeout=timeout,
            fail_closed=closed,
            started=started,
            defer_fields=_defer_fields(tool, args, run_id, reviewer, defer),
            model=model,
            models=models,
            provider=provider,
            tags=tags,
        )
    except Exception as exc:  # noqa: BLE001 - the last line of defence: never raise into the host
        v = _degraded(BAD_RESPONSE, fail_closed=closed, error=f"{type(exc).__name__}: {exc}", started=started)
        note_degraded(v, "")
        return v


def _names(value: Any) -> List[str]:
    """A ``models`` or ``tags`` argument as the list of names it means: a
    single string is one name (``models="gpt-5-nano"``, never its
    characters, finding E2E-13), None or empty is none, any other iterable
    is its items as strings."""
    if not value:
        return []
    if isinstance(value, (str, bytes)):
        return [value.decode("utf-8", "replace") if isinstance(value, bytes) else value]
    return [str(x) for x in value]


def _defer_fields(tool: Optional[str], args: Optional[Mapping[str, Any]], run_id: Optional[str], reviewer: Optional[str], defer: bool) -> Dict[str, Any]:
    """The app approval fields admit() sends to the org's admit route: only
    those the caller set (W3-APPROVALS)."""
    out: Dict[str, Any] = {}
    if tool:
        out["tool"] = str(tool)
    if args is not None:
        out["args"] = dict(args) if isinstance(args, Mapping) else args
    if run_id:
        out["run_id"] = str(run_id)
    if reviewer:
        out["reviewer"] = str(reviewer)
    if defer is True:
        out["defer"] = True
    return out


def _is_org_admission(url: str, origin: str) -> bool:
    """Whether the check goes to the organization's admit route: an org
    origin, or an explicit endpoint on its /v1/sdk/admit path."""
    if origin in (ORG, PLAN_ORG):
        return True
    if origin != EXPLICIT:
        return False
    try:
        from urllib.parse import urlsplit

        return urlsplit(url).path.rstrip("/").endswith(SDK_ADMIT_PATH)
    except Exception:  # noqa: BLE001
        return False


def _resolve_fail_closed(arg: Optional[bool]) -> bool:
    """The per-call option, else ``SUPERBASED_ADMISSION_FAIL_CLOSED``."""
    try:
        if arg is not None:
            return bool(arg)
        raw = (os.environ.get("SUPERBASED_ADMISSION_FAIL_CLOSED") or "").strip().lower()
        return raw not in ("", "0", "false", "no", "off")
    except Exception:  # noqa: BLE001
        return False


def _machine_admission_url() -> Tuple[str, str]:
    """This machine's admission check and "", or "" and why none answers
    there (init()'s machine_admission, re-asked while none answers): the one
    discovery advertised (loopback only), else the machine URL's route."""
    from . import _plan

    plan = _plan()
    if plan is None:
        return DEFAULT_ADMISSION_ENDPOINT, ""
    if plan.machine_recheck is not None:
        return plan.machine_recheck.current()
    if plan.machine_admit_url or plan.machine_admit_why:
        return plan.machine_admit_url, plan.machine_admit_why
    return plan.node_url.rstrip("/") + _dest.ADMISSION_PATH, ""


def _machine_unavailable(why: str, fail_closed: bool, started: float) -> Verdict:
    """admit() when no admission check answers on this machine: no check and
    no call (admission-route-cases.json machine_admission). Starts a
    background re-ask when one is due."""
    from . import _plan

    plan = _plan()
    if plan is not None and plan.machine_recheck is not None:
        plan.machine_recheck.ask_when_due()
    reason = _dest.MACHINE_REASON.replace("{why}", why)
    v = _degraded(UNAVAILABLE, fail_closed=fail_closed, error=reason, started=started)
    v.reason = reason
    note_degraded(v, "")
    return v


def _admit(message: Any, *, started: float, **kw: Any) -> Verdict:
    env = os.environ
    fail_closed = bool(kw["fail_closed"])  # resolved by admit()
    explicit = bool(kw["endpoint"] or kw["org_url"] or (env.get("SUPERBASED_ADMISSION_ENDPOINT") or "").strip())
    st = route_state()
    if not explicit:
        _announce(st)
        if st.route == _seam.NONE:
            # No route configured: no check and no network call (never a
            # silent 127.0.0.1:8081 fallback).
            v = _degraded(_seam.ROUTE_NOT_CONFIGURED, fail_closed=fail_closed, error=_seam.ROUTE_NONE_REASON, started=started)
            v.reason = _seam.ROUTE_NONE_REASON
            note_degraded(v, "")
            _stamp_span(v)
            return v
        if st.route == _seam.IN_SDK:
            local = _in_sdk(message, kw, env, fail_closed, started, st)
            if local is not None:
                _stamp_span(local)
                return local
    url, origin, init_key = _resolve_url(kw["endpoint"], kw["org_url"], env)
    if not explicit and st.route in (_seam.ORG, _seam.IN_SDK) and st.gateway:
        url, origin = st.gateway + SDK_ADMIT_PATH, ORG
        if st.route == _seam.ORG:
            report_state(st)
    elif not explicit and st.route == _seam.ORG:
        # A legacy online destination with no gateway or key: no check and no
        # call to this machine (never a silent fallback).
        v = _degraded(_seam.ROUTE_NOT_CONFIGURED, fail_closed=fail_closed, error=_seam.ROUTE_ORG_MISSING, started=started)
        v.reason = _seam.ROUTE_ORG_MISSING
        note_degraded(v, "")
        _stamp_span(v)
        return v
    elif not explicit and st.route == _seam.EDGE:
        url, origin, init_key = _machine_admission_url()[0], MACHINE, ""
    if not url and origin == MACHINE:
        url, why = _machine_admission_url()  # a re-ask may have found it meanwhile
        if not url:
            v = _machine_unavailable(why, fail_closed, started)
            _stamp_span(v)
            return v

    # Identity: the argument, else the request scope (propagate_attributes),
    # else init()'s process-wide value (contract section 2).
    scope = _scope_values()
    base = _init_identity()
    fields: Dict[str, Any] = {
        "text": "" if message is None else str(message),
        "tenant": kw["tenant"] or scope.get("tenant") or base.get("tenant", ""),
        "user": kw["user"] or scope.get("user") or base.get("user", ""),
        "session": kw["session"] or scope.get("session_id") or base.get("session_id", ""),
        # service.name: service-scoped budget caps bind on it, on the
        # machine and on the org.
        "service": _service_name(env),
        "trace_id": kw["trace_id"] or _current_trace_id(),
        "request_id": kw["request_id"] or "",
    }
    # The request subject the policy's selector and allow-lists read (C11):
    # sent only when the caller set it.
    for name in ("model", "provider"):
        if kw.get(name):
            fields[name] = str(kw[name])
    for name in ("models", "tags"):
        names = _names(kw.get(name))
        if names:
            fields[name] = names
    # The app approval fields and this process's instance id (the org
    # check's rate.per_instance bucket, apps seam P7) go to the org's admit
    # route only, never to a machine (W3-APPROVALS); the fallback below sends
    # the plain payload.
    payload = json.dumps(fields).encode("utf-8")
    first = payload
    if _is_org_admission(url, origin):
        first = json.dumps(dict(fields, instance_id=_instance_id(), **(kw["defer_fields"] or {}))).encode("utf-8")

    v = _post(url, origin, init_key, first, kw, env, fail_closed, started)
    if origin in (ORG, PLAN_ORG) and not v.degraded and v.mode == "off":
        # The org has no admission policy, so it made no decision (L-05).
        # Under destination both, this machine's policy decides; otherwise
        # the verdict says nothing decided.
        from . import _plan
        from ._destination import BOTH

        plan = _plan()
        if origin == PLAN_ORG and plan is not None and plan.destination == BOTH:
            # The key never goes to the machine, not even an explicit one.
            hdrs = {k: v for k, v in (kw["headers"] or {}).items() if str(k).lower() != "authorization"}
            machine_url, why = _machine_admission_url()
            if machine_url:
                v = _post(machine_url, MACHINE, "", payload, dict(kw, api_key=None, headers=hdrs), env, fail_closed, started)
            else:
                v = _machine_unavailable(why, fail_closed, started)
        else:
            v = _degraded(ADMISSION_OFF, fail_closed=fail_closed, http_status=v.http_status, error="the organization answered mode off", started=started)
            note_degraded(v, url)
    _stamp_span(v)
    return v


def _refusal_of(exc: Any, raw: bytes) -> Optional[_planrefusal.PlanRefusalError]:
    """The plan refusal in an HTTP error answer, if it is one (contract
    plan-refusal-cases.json: 403 and 429 only)."""
    if exc.code not in (403, 429):
        return None
    try:
        return _planrefusal.parse_plan_refusal(exc.code, raw, dict(exc.headers or {}))
    except Exception:  # noqa: BLE001 - reporting never breaks admit()
        return None


def _error_body(exc: Any, deadline: float) -> bytes:
    """An HTTP error answer's body, read within the call's deadline."""
    try:
        return _http.read_bounded(exc, deadline, _http.ADMIT_BODY_CAP)
    except Exception:  # noqa: BLE001 - reporting never breaks admit()
        return b""


def _post(url: str, origin: str, init_key: str, payload: bytes, kw: Mapping[str, Any], env: Mapping[str, str], fail_closed: bool, started: float) -> Verdict:
    """One admission request to ``url``; a failure is a counted degraded
    verdict. The caller stamps the span with the final verdict."""
    import http.client
    import urllib.error
    import urllib.request

    timeout = kw["timeout"]
    if timeout is None:
        timeout = _advertised_timeout(url) or DEFAULT_ADMIT_TIMEOUT
    # One deadline for connect, headers AND body (review FR-S09).
    deadline = time.monotonic() + max(0.001, float(timeout))

    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    # The credential goes to the org (a URL built from an org address) or to
    # an explicit remote endpoint, never to this machine's own routes. An
    # explicit api_key= is the caller's call.
    key = kw["api_key"] or ""
    if not key and (origin in (ORG, PLAN_ORG) or (origin == EXPLICIT and not _http.is_loopback_url(url))):
        key = init_key or env.get("SUPERBASED_API_KEY") or ""
    if key:
        hdrs["Authorization"] = "Bearer " + key
    if kw["headers"]:
        hdrs.update({str(k): str(v) for k, v in kw["headers"].items()})
    req = urllib.request.Request(url, data=payload, headers=hdrs, method="POST")

    def fail(cause: str, status: int = 0, error: str = "", refusal: Optional[_planrefusal.PlanRefusalError] = None, said: Optional[Mapping[str, str]] = None) -> Verdict:
        v = _degraded(cause, fail_closed=fail_closed, http_status=status, error=error, started=started, plan_refusal=refusal)
        note_degraded(v, url, said)
        return v

    try:
        # The shared opener: never follows a redirect (the key must not ride
        # to a host it was not sent to), and a loopback check never goes
        # through an HTTP(S)_PROXY from the environment.
        with _http._opener(_http.is_loopback_url(url)).open(req, timeout=max(0.001, float(timeout))) as resp:
            status = getattr(resp, "status", 200)
            _remember_timeout(url, _first_present(resp.headers.get, TIMEOUT_HEADERS))
            raw = _http.read_bounded(resp, deadline, _http.ADMIT_BODY_CAP)
    except urllib.error.HTTPError as exc:
        body = _error_body(exc, deadline)
        refusal = _refusal_of(exc, body)
        said = server_said(body, key) if refusal is None else None
        error = f"HTTP {exc.code}"
        if refusal is not None:
            error += f" {refusal.code}: {refusal.message}"
        elif said:
            error += f" {said['error']}" + (f": {said['next'] or said['message']}" if said["next"] or said["message"] else "")
        if exc.code in (403, 404):
            return fail(UNAVAILABLE, exc.code, error, refusal, said)
        return fail(HTTP_ERROR, exc.code, error, refusal, said)
    except (socket.timeout, TimeoutError) as exc:
        return fail(TIMEOUT, error=str(exc) or "timed out")
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return fail(TIMEOUT, error=str(reason) or "timed out")
        return fail(TRANSPORT, error=str(reason))
    except (http.client.HTTPException, OSError, ValueError) as exc:
        return fail(TRANSPORT, error=f"{type(exc).__name__}: {exc}")

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return fail(BAD_RESPONSE, status, f"{type(exc).__name__}: {exc}")
    if not isinstance(data, dict):
        return fail(BAD_RESPONSE, status, f"response body is {type(data).__name__}, not an object")
    if not isinstance(data.get("allowed"), bool):
        return fail(BAD_RESPONSE, status, "response field 'allowed' is missing or not a boolean")
    _remember_timeout(url, _first_present(data.get, TIMEOUT_FIELDS))
    v = Verdict(data)
    v.http_status = status
    return v


# --- admission route (contract ai-apps-seam 2.2, 2.3, 2.7) -------------------------


class RouteState:
    """The route resolved at init (or from the environment before init),
    plus the in-SDK policy and lease clients."""

    def __init__(self, route: str, source: str, gateway: str = "", key: str = "", policy: Optional[_seam.PolicyClient] = None) -> None:
        self.route = route
        self.source = source
        self.gateway = gateway
        self._key = key
        self.policy = policy
        self.bucket = _seam.RateBucket()
        self.lease: Optional[_seam.LeaseClient] = None
        self.pulled_at = 0.0
        self.announced_version = 0
        self.announced = False
        self.reported_sig = ""
        self.reported_at = 0.0
        self.lock = threading.Lock()


_ROUTE: Optional[RouteState] = None
POLICY_REFRESH_SECONDS = 60.0


def _log_line(line: str) -> None:
    LOG.warning(line)


def configure_route(plan: Any, env: Mapping[str, str], argument: Optional[str], pin_argument: Optional[str] = None) -> RouteState:
    """Resolve and announce the admission route for ``plan`` (init())."""
    global _ROUTE
    route, source = _seam.resolve_route(argument, env.get(_seam.ENV_ROUTE), plan.sdk_route, plan.destination, plan.source)
    gateway = plan.gateway_url if plan.online_ready else ""
    if route in (_seam.IN_SDK, _seam.ORG) and not gateway and source != _seam.SRC_LEGACY:
        raise ValueError(
            f"superbased: admission route {route} needs the organization's gateway and an SDK key: run "
            "superbased-sdk setup, or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY; see " + _seam.DOCS_ROUTE
        )
    policy = None
    if route == _seam.IN_SDK:
        pin = (pin_argument or env.get(_seam.ENV_PIN) or plan.policy_key_pin or "").strip().lower()
        org_id = (env.get(_seam.ENV_ORG_ID) or plan.org_id or "").strip()
        # The bound app comes as a pair: the environment's, else the file's.
        service = getattr(plan, "bound_service", "") or ""
        environment_id = getattr(plan, "bound_environment_id", "") or ""
        if (env.get(_seam.ENV_BOUND_SERVICE) or "").strip():
            service, environment_id = env[_seam.ENV_BOUND_SERVICE], env.get(_seam.ENV_BOUND_ENVIRONMENT_ID) or ""
        service, environment_id = service.strip(), environment_id.strip()
        warning = _seam.seam_credential_warning(pin, org_id, service)
        if warning:
            _log_line(warning)
            pin = ""
        policy = _seam.PolicyClient(
            gateway, plan._key, pin, org_id, _fetch, log=_log_line,
            service=service, environment_id=environment_id,
            # Next to the SDK-held credential file this plan read (or would).
            floor_path=_seam.policy_floor_path(str(dict(getattr(plan, "sdk_file", ()) or ()).get("path") or "")),
        )
    _ROUTE = RouteState(route, source, gateway, plan._key, policy)
    # A configured route is announced at init; a derived one (legacy
    # destination, or none) at the first admit(), so an app that never
    # admits logs nothing new.
    if source in (_seam.SRC_ARGUMENT, _seam.SRC_ENV, _seam.SRC_SDK_FILE):
        _announce(_ROUTE)
    why = getattr(plan, "machine_admit_why", "")
    if route in (_seam.EDGE, _seam.BOTH) and why:
        # Said once at init, not as a connection error on every admit().
        line = _dest.MACHINE_INIT_WARNING.replace("{route}", route).replace("{why}", why)
        if line not in _WARNED_LINES:
            _WARNED_LINES.add(line)
            LOG.warning(line)
    return _ROUTE


def _announce(st: "RouteState") -> None:
    if not st.announced:
        st.announced = True
        LOG.info(_seam.announce_line(st.route, st.source))


def route_state() -> RouteState:
    """The configured route; before init(), the environment's (else none)."""
    if _ROUTE is not None:
        return _ROUTE
    # SUPERBASED_ORG_URL alone is the legacy inferred online destination.
    org_env = (os.environ.get("SUPERBASED_ORG_URL") or "").strip()
    try:
        route, source = _seam.resolve_route(None, os.environ.get(_seam.ENV_ROUTE), None, "online" if org_env else "", "inferred" if org_env else _seam.SRC_DEFAULT)
    except _seam.RouteError:
        route, source = _seam.NONE, _seam.SRC_DEFAULT
    if route in (_seam.IN_SDK, _seam.ORG):
        org = (os.environ.get("SUPERBASED_ORG_URL") or "").strip().rstrip("/")
        return RouteState(route if route == _seam.ORG else _seam.ORG, source, org, os.environ.get("SUPERBASED_API_KEY") or "")
    return RouteState(route, source)


# Init warnings already logged in this process (configure_route).
_WARNED_LINES: set = set()


def reset_route_for_tests() -> None:
    global _ROUTE
    _ROUTE = None
    _WARNED_LINES.clear()


def _fetch(method: str, url: str, headers: Mapping[str, str], body: Optional[bytes]) -> Tuple[int, Mapping[str, str], bytes]:
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with _http._opener(_http.is_loopback_url(url)).open(req, timeout=5.0) as resp:
            return getattr(resp, "status", 200), dict(resp.headers.items()), resp.read(1 << 20)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, b""


def _instance_id() -> str:
    global _INSTANCE
    if not _INSTANCE:
        _INSTANCE = os.urandom(8).hex()
    return _INSTANCE


_INSTANCE = ""


def _lease_post(st: RouteState) -> Any:
    def post(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            status, _, raw = _fetch(
                "POST", st.gateway + "/v1/sdk/lease",
                {"Authorization": "Bearer " + st._key, "Content-Type": "application/json", "Accept": "application/json"},
                json.dumps(body).encode("utf-8"),
            )
        except Exception:  # noqa: BLE001
            return None
        if status != 200:
            return None
        try:
            d = json.loads(raw.decode("utf-8"))
        except ValueError:
            return None
        return d if isinstance(d, dict) else None

    return post


def _in_sdk(message: Any, kw: Mapping[str, Any], env: Mapping[str, str], fail_closed: bool, started: float, st: RouteState) -> Optional[Verdict]:
    """The in-SDK check, or None when the request goes to the org check
    (judged or refused policy, no pin, nothing applied, a strict cap)."""
    pol = st.policy
    if pol is None or not pol.pin:
        return None
    now = time.monotonic()
    if now - st.pulled_at >= POLICY_REFRESH_SECONDS or st.pulled_at == 0.0:
        st.pulled_at = now
        pol.refresh()
        if pol.version and pol.version != st.announced_version:
            st.announced_version = pol.version
            LOG.info(_seam.announce_line(st.route, st.source, pol.version))
        report_state(st)
    acc = pol.accepted
    if acc is None or acc.get("judged"):
        return None
    if st.lease is None:
        st.lease = _seam.LeaseClient(_lease_post(st), _instance_id())
        st.lease.acquire()
    where, reason, degraded = st.lease.check()
    if where == "org":
        return None
    if where == "deny":
        return Verdict(None, allowed=False, decision="deny", severity="warn", criterion="budget.lease", reason=reason, mode="enforce", latency_ms=int((time.monotonic() - started) * 1000))
    scope = _scope_values()
    req = {
        "text": "" if message is None else str(message),
        # The applies_to subject is the verified bound service (finding M1),
        # never the app's own service.name.
        "service": acc.get("service") or "",
        "key_id": (st._key.partition(".")[0] if st._key else ""),
        "model": kw.get("model") or "",
        "models": _names(kw.get("models")),
        "provider": kw.get("provider") or "",
        "tags": _names(kw.get("tags") or scope.get("tags")),
    }
    r = _seam.evaluate(acc["body"], req, st.bucket)
    v = Verdict(
        None,
        allowed=r["allowed"],
        decision=r["decision"],
        severity=r["severity"],
        criterion=r["criterion"],
        reason=r["reason"],
        mode=r["mode"],
        degraded=r["degraded"] or degraded,
        retry_after_ms=r["retry_after_ms"],
        latency_ms=int((time.monotonic() - started) * 1000),
    )
    return v


# --- policy state report (contract 2.4) and the lease draw (2.3) ------------------

STATE_REPORT_EVERY_SECONDS = 3600.0


def state_report_body(st: RouteState) -> Dict[str, Any]:
    """The POST /v1/sdk/policy/state body for ``st`` (status none off in-sdk)."""
    from . import __version__

    if st.policy is not None:
        return st.policy.state_report(_instance_id(), st.route, st.source, "python", __version__)
    return {
        "family": "admission.input", "instance_id": _instance_id(), "route": st.route, "route_source": st.source,
        "applied_version": 0, "status": "none", "capabilities": list(_seam.ADVERTISED),
        "sdk_lang": "python", "sdk_version": __version__,
    }


def report_state(st: RouteState) -> None:
    """Send the state report on a status or version change and at most once
    an hour otherwise, off the request path. Only with a gateway and a key
    (an edge or unconfigured route has no one to tell)."""
    if not st.gateway or not st._key:
        return
    body = state_report_body(st)
    sig = "%s|%s|%s" % (body.get("status"), body.get("applied_version"), body.get("reject_code", ""))
    now = time.monotonic()
    with st.lock:
        if sig == st.reported_sig and st.reported_at and now - st.reported_at < STATE_REPORT_EVERY_SECONDS:
            return
        st.reported_sig, st.reported_at = sig, now
    raw = json.dumps(body).encode("utf-8")
    fetch = _fetch

    def send() -> None:
        try:
            fetch("POST", st.gateway + "/v1/sdk/policy/state",
                  {"Authorization": "Bearer " + st._key, "Content-Type": "application/json", "Accept": "application/json"}, raw)
        except Exception:  # noqa: BLE001 - retried at the next change or hour
            pass

    threading.Thread(target=send, name="superbased-policy-state", daemon=True).start()


def draw_from_span(span: Any) -> None:
    """Draw a finished LLM span's tokens from the held slices: its
    gen_ai.usage.total_tokens, else input + output. Spans set_usage() and
    auto-instrumentation write both reach here."""
    st = _ROUTE
    if st is None or st.lease is None or not st.lease.leases:
        return
    try:
        attrs = getattr(span, "attributes", None) or {}
        total = attrs.get("gen_ai.usage.total_tokens")
        if total is None:
            total = int(attrs.get("gen_ai.usage.input_tokens") or 0) + int(attrs.get("gen_ai.usage.output_tokens") or 0)
        if int(total) > 0:
            st.lease.record(int(total))
    except Exception:  # noqa: BLE001 - a draw never breaks export
        pass


def release_leases() -> None:
    """Settle the held slices at what was spent (shutdown)."""
    st = _ROUTE
    if st is not None and st.lease is not None:
        try:
            st.lease.release()
        except Exception:  # noqa: BLE001 - the org reclaims it at its TTL
            pass
