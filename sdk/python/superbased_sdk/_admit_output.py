"""``admit_output()``: check a model's FINAL answer against the organization's
output guardrails (its published ``admission.output`` policy) before the app
shows it to the end user. Standard library only.

The answer goes to the org's ``POST /v1/sdk/admit/output``, which decides with
the same output engine and judge the org's AI gateway runs on streamed
answers. Use it when the app calls its model provider directly; an app whose
model calls go through the org's AI gateway has its answers checked there as
they stream.

Never raises into the host. When no decision can be obtained the answer is
released (fail open, the default) or withheld (``fail_closed=True``);
``degraded`` says why.
"""

from __future__ import annotations

import json
import os
import socket
import time
from typing import Any, Dict, List, Mapping, Optional

from . import _http, _planrefusal, _seam
from ._admit import (
    BAD_RESPONSE,
    DEFAULT_ADMIT_TIMEOUT,
    HTTP_ERROR,
    TIMEOUT,
    TRANSPORT,
    UNAVAILABLE,
    _current_trace_id,
    _init_identity,
    _scope_values,
    _service_name,
)

SDK_ADMIT_OUTPUT_PATH = "/v1/sdk/admit/output"

# OUTPUT_TOO_LARGE is the degraded cause of an answer the organization would
# not check because it is too large (HTTP 413: the route takes at most 512 KiB
# of request body). Such an answer is withheld unless ``release_too_large`` is
# set: an answer too large to check is not a reason to show it unchecked.
OUTPUT_TOO_LARGE = "output-too-large"

# OUTPUT_CHECK_MAX_BODY_BYTES is the most request body the organization's
# output check accepts (the server's AdmitOutputMaxBodyBytes, 512 KiB).
# admit_output measures the UTF-8 encoded body it would send (the answer, its
# JSON escaping and the identifiers) and does not send one over this: the
# server would answer 413 before reading it and close the connection, which
# the client sees as a reset, not a 413 (RV2-OUT-2). Such an answer is
# degraded OUTPUT_TOO_LARGE without a call.
OUTPUT_CHECK_MAX_BODY_BYTES = 512 * 1024


def _s(d: Mapping[str, Any], key: str) -> str:
    v = d.get(key)
    return v if isinstance(v, str) else ""


def _n(d: Mapping[str, Any], key: str) -> int:
    v = d.get(key)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return 0
    return int(v)


class OutputVerdict:
    """The result of :func:`admit_output`.

    ``allowed``: whether the answer may be shown, as it is or as
    ``redacted_text`` when ``decision`` is ``"redact"``. Under ``observe`` the
    org records what it would decide and always allows. ``mode`` is
    ``"off"`` when the org has no output guardrails in force.
    """

    __slots__ = (
        "allowed", "decision", "severity", "criterion", "reason", "mode", "redacted_text",
        "flags", "not_enforced", "judge_used", "latency_ms", "verdict_id", "policy_version",
        "degraded", "http_status", "error", "plan_refusal",
    )

    def __init__(self, data: Optional[Mapping[str, Any]] = None) -> None:
        d = data or {}
        self.allowed: bool = d.get("allowed") is True
        self.decision: str = _s(d, "decision") or ("allow" if self.allowed else "deny")
        self.severity: str = _s(d, "severity")
        self.criterion: str = _s(d, "criterion")
        self.reason: str = _s(d, "reason")
        self.mode: str = _s(d, "mode")
        self.redacted_text: str = _s(d, "redacted_text")
        flags = d.get("flags")
        self.flags: List[str] = [f for f in flags if isinstance(f, str)] if isinstance(flags, list) else []
        self.not_enforced: bool = d.get("not_enforced") is True
        self.judge_used: bool = d.get("judge_used") is True
        self.latency_ms: int = _n(d, "latency_ms")
        self.verdict_id: str = _s(d, "verdict_id")
        self.policy_version: str = _s(d, "policy_version")
        self.degraded: str = ""
        self.http_status: int = 0
        self.error: str = ""
        self.plan_refusal: Optional[_planrefusal.PlanRefusalError] = None

    def to_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__ if k != "plan_refusal"}

    def __repr__(self) -> str:
        return f"OutputVerdict(allowed={self.allowed!r}, decision={self.decision!r}, criterion={self.criterion!r}, degraded={self.degraded!r})"


def _degraded(cause: str, fail_closed: bool, started: float, status: int = 0, error: str = "") -> OutputVerdict:
    v = OutputVerdict({"allowed": not fail_closed, "decision": "deny" if fail_closed else "allow"})
    v.reason = "output check unavailable" if fail_closed else ""
    v.degraded = cause
    v.http_status = status
    v.error = error[:300]
    v.latency_ms = int((time.monotonic() - started) * 1000)
    return v


def _target(endpoint: Optional[str], org_url: Optional[str], env: Mapping[str, str]) -> "tuple[str, str]":
    """(url, init key): ``endpoint``, ``org_url``, the org ``init()``'s
    destination chose, then ``$SUPERBASED_ORG_URL``. Output guardrails are an
    organization policy, so there is no machine fallback: no org is ("", "")."""
    from . import _plan

    plan = _plan()
    init_key = getattr(plan, "_key", "") if plan is not None else ""
    if endpoint:
        return endpoint, init_key
    if org_url:
        return org_url.rstrip("/") + SDK_ADMIT_OUTPUT_PATH, init_key
    if plan is not None and getattr(plan, "online_ready", False) and plan.gateway_url:
        return plan.gateway_url + SDK_ADMIT_OUTPUT_PATH, init_key
    org = (env.get("SUPERBASED_ORG_URL") or "").strip()
    if org:
        return org.rstrip("/") + SDK_ADMIT_OUTPUT_PATH, init_key
    return "", ""


def admit_output(
    text: Any,
    *,
    model: Optional[str] = None,
    requested_model: Optional[str] = None,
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
    dry_run: bool = False,
    release_too_large: Optional[bool] = None,
) -> OutputVerdict:
    """Check a model's final answer against the organization's output
    guardrails before showing it::

        answer = call_model(prompt)
        v = admit_output(answer, model="gpt-5", session="s1")
        if not v.allowed:
            return "Sorry, I can't share that answer."
        return v.redacted_text if v.decision == "redact" else answer

    For a streamed answer, check the whole text once the stream ends (hold
    the stream until then for a guarantee), or check the text so far at
    points of your choosing and stop the stream on a deny; see the README.

    Endpoint: ``endpoint`` (a full URL), ``org_url`` + /v1/sdk/admit/output,
    the org ``init()`` chose, then ``$SUPERBASED_ORG_URL``. With none, nothing
    is called and the verdict is degraded ``route_not_configured``.
    Credential: ``api_key``, else ``init()``'s key or ``$SUPERBASED_API_KEY``.
    ``fail_closed`` defaults to ``$SUPERBASED_OUTPUT_FAIL_CLOSED`` (false).
    An answer too large to check (degraded ``output-too-large``: its UTF-8
    encoded check body is over ``OUTPUT_CHECK_MAX_BODY_BYTES``, so nothing is
    sent, or the organization answered HTTP 413) is withheld whatever
    ``fail_closed`` says, unless ``release_too_large``
    (``$SUPERBASED_OUTPUT_RELEASE_TOO_LARGE``) is set; ``release_too_large``
    never overrides ``fail_closed``. A server older than v1.49.0 has no output route: its 404 is
    ``admission-unavailable`` and the answer is released unless
    ``fail_closed``.

    Never raises."""
    started = time.monotonic()
    env = os.environ
    if fail_closed is None:
        raw_fc = (env.get("SUPERBASED_OUTPUT_FAIL_CLOSED") or "").strip().lower()
        fail_closed = raw_fc not in ("", "0", "false", "no", "off")
    if release_too_large is None:
        raw_rel = (env.get("SUPERBASED_OUTPUT_RELEASE_TOO_LARGE") or "").strip().lower()
        release_too_large = raw_rel not in ("", "0", "false", "no", "off")
    try:
        return _admit_output(
            text, started=started, env=env, fail_closed=bool(fail_closed), model=model,
            requested_model=requested_model, tenant=tenant, user=user, session=session,
            trace_id=trace_id, request_id=request_id, endpoint=endpoint, org_url=org_url,
            api_key=api_key, headers=headers, timeout=timeout, dry_run=dry_run,
            release_too_large=bool(release_too_large),
        )
    except Exception as exc:  # noqa: BLE001 - never raise into the host
        return _degraded(BAD_RESPONSE, bool(fail_closed), started, error=f"{type(exc).__name__}: {exc}")


def _too_large(fail_closed: bool, release_too_large: bool, started: float, http_status: int, error: str) -> OutputVerdict:
    """The verdict for an answer too large to check (RV2-OUT-2). Withheld by
    default whatever ``fail_closed`` says (releasing it would show it
    unchecked); ``release_too_large`` releases it, never under
    ``fail_closed``."""
    release = release_too_large and not fail_closed
    v = _degraded(OUTPUT_TOO_LARGE, not release, started, http_status, error)
    if not release:
        v.reason = "answer too large to check"
    return v


def _encode_body(body: Mapping[str, Any]) -> bytes:
    """The check body as UTF-8 JSON, the bytes the server's cap counts. Not
    ``ensure_ascii`` (each non-ASCII character would take 6 or 12 bytes as an
    escape, so an answer the TypeScript SDK can check would be too large
    here); a text with a lone surrogate, which UTF-8 cannot carry, falls back
    to the escaped form."""
    try:
        return json.dumps(body, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(body).encode("utf-8")


def _admit_output(text: Any, *, started: float, env: Mapping[str, str], fail_closed: bool, **kw: Any) -> OutputVerdict:
    import http.client
    import urllib.error
    import urllib.request

    url, init_key = _target(kw["endpoint"], kw["org_url"], env)
    if not url:
        return _degraded(_seam.ROUTE_NOT_CONFIGURED, fail_closed, started, error="no organization URL: set org_url or SUPERBASED_ORG_URL")
    scope = _scope_values()
    ident = _init_identity()
    body: Dict[str, Any] = {
        "text": "" if text is None else str(text),
        "tenant": kw["tenant"] or scope.get("tenant") or ident.get("tenant") or "",
        "user": kw["user"] or scope.get("user") or ident.get("user") or "",
        "session": kw["session"] or scope.get("session_id") or ident.get("session_id") or "",
        "service": _service_name(env),
        "trace_id": kw["trace_id"] if kw["trace_id"] is not None else _current_trace_id(),
        "request_id": kw["request_id"] or "",
    }
    if kw["model"]:
        body["model"] = kw["model"]
    if kw["requested_model"]:
        body["requested_model"] = kw["requested_model"]
    if kw["dry_run"]:
        body["dry_run"] = True
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    key = kw["api_key"] or init_key or env.get("SUPERBASED_API_KEY") or ""
    if key:
        hdrs["Authorization"] = "Bearer " + key
    if kw["headers"]:
        hdrs.update({str(k): str(v) for k, v in kw["headers"].items()})
    timeout = kw["timeout"] if kw["timeout"] is not None else DEFAULT_ADMIT_TIMEOUT
    deadline = time.monotonic() + max(0.001, float(timeout))
    payload = _encode_body(body)
    if len(payload) > OUTPUT_CHECK_MAX_BODY_BYTES:
        return _too_large(
            fail_closed, kw["release_too_large"], started, 0,
            f"the answer's check body is {len(payload)} bytes; the output check accepts at most {OUTPUT_CHECK_MAX_BODY_BYTES}",
        )
    req = urllib.request.Request(url, data=payload, headers=hdrs, method="POST")
    try:
        # The shared opener: never follows a redirect, and a loopback check
        # never goes through an HTTP(S)_PROXY from the environment.
        with _http._opener(_http.is_loopback_url(url)).open(req, timeout=max(0.001, float(timeout))) as resp:
            status = getattr(resp, "status", 200)
            raw = _http.read_bounded(resp, deadline, _http.OUTPUT_BODY_CAP)
    except urllib.error.HTTPError as exc:
        if exc.code == 413:
            # A server with a lower cap than OUTPUT_CHECK_MAX_BODY_BYTES (or a
            # proxy in front of it) that still answered 413.
            return _too_large(fail_closed, kw["release_too_large"], started, 413, "HTTP 413: the answer is larger than the output check accepts")
        refusal = None
        if exc.code in (403, 429):
            try:
                refusal = _planrefusal.parse_plan_refusal(exc.code, _http.read_bounded(exc, deadline, _http.ADMIT_BODY_CAP), dict(exc.headers or {}))
            except Exception:  # noqa: BLE001
                refusal = None
        # 404 is also a server older than v1.49.0 (no output route).
        cause = UNAVAILABLE if exc.code in (403, 404) else HTTP_ERROR
        v = _degraded(cause, fail_closed, started, exc.code, f"HTTP {exc.code}" + (f" {refusal.code}" if refusal is not None else ""))
        v.plan_refusal = refusal
        return v
    except (socket.timeout, TimeoutError) as exc:
        return _degraded(TIMEOUT, fail_closed, started, error=str(exc) or "timed out")
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return _degraded(TIMEOUT, fail_closed, started, error=str(reason) or "timed out")
        return _degraded(TRANSPORT, fail_closed, started, error=str(reason))
    except (http.client.HTTPException, OSError, ValueError) as exc:
        return _degraded(TRANSPORT, fail_closed, started, error=f"{type(exc).__name__}: {exc}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return _degraded(BAD_RESPONSE, fail_closed, started, status, f"{type(exc).__name__}: {exc}")
    if not isinstance(data, dict) or not isinstance(data.get("allowed"), bool):
        return _degraded(BAD_RESPONSE, fail_closed, started, status, "response field 'allowed' is missing or not a boolean")
    v = OutputVerdict(data)
    v.http_status = status
    return v
