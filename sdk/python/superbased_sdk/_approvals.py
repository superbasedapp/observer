"""App approvals (AI gateway competitive build-out, wave 3, lane
W3-APPROVALS): park a tool call for a named person to approve, wait for the
decision, and redeem it once, bound to the exact call.

- ``request_approval(tool, args, ...)`` parks any tool call
  (``POST /v1/sdk/approvals``); no admission verdict is needed.
- ``admit(message, defer=True, tool=..., args=...)`` parks an ``ask`` the
  organization routes to a person (``code == "approval_required"``).
- ``get_approval(id)`` reads its state; ``wait_for_approval(id, timeout)``
  polls until it is decided or the time is up, and never raises.
- ``consume_approval(id, tool, args, ...)`` presents the call again and
  returns a ``Verdict``: ``allowed`` exactly once, for exactly that call.

Online only: the organization's ``/v1/sdk/approvals`` with the SDK key,
which never goes anywhere else. The organization's app approvals are off by
default; until an admin turns them on every call here raises
``ApprovalError`` with ``code == "not_found"``. Standard library only.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional
from urllib.parse import quote

from . import _control, _http, _planrefusal
from ._admit import Verdict, _current_trace_id, _service_name

APPROVALS_PATH = "/v1/sdk/approvals"
# How long to wait between polls when the answer names no retry_after_ms.
DEFAULT_APPROVAL_POLL_MS = 5000
# The code of a deferred ask (202) and of a second use of one approval (409).
APPROVAL_REQUIRED = "approval_required"
APPROVAL_ALREADY_USED = "approval_already_used"

# wait_for_approval's answers besides an approval status.
WAIT_TIMEOUT = "timeout"
WAIT_NOT_FOUND = "not_found"
WAIT_ERROR = "error"


class ApprovalError(RuntimeError):
    """An approvals call that did not succeed: no organization destination,
    no answer, or a refusal (``not_found`` while the org's app approvals are
    off or for an unknown id, ``bad_request`` for a malformed call or a
    reviewer not on the org's list). ``status`` is 0 when there was no HTTP
    answer; ``code`` the control API's error code or a client reason;
    ``plan_refusal`` the org's plan refusal when there is one."""

    def __init__(self, op: str, message: str, *, status: int = 0, code: str = "", plan_refusal: Any = None) -> None:
        super().__init__(f"{op}: {message}")
        self.op = op
        self.status = status
        self.code = code
        self.plan_refusal = plan_refusal


@dataclass(frozen=True)
class Approval:
    """An approval's state as the organization answers it (never content):
    ``status`` is ``pending``, ``approved``, ``denied``, ``expired``,
    ``consumed`` or ``invalidated``; ``expires_at`` and ``decided_at`` are
    RFC 3339 text ("" when unset); ``retry_after_ms`` is how long to wait
    before polling again while pending (0 otherwise). ``raw`` is the answer
    as decoded."""

    id: str
    status: str
    expires_at: str = ""
    decided_at: str = ""
    retry_after_ms: int = 0
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Any) -> Optional["Approval"]:
        """The approval view ``d`` as an Approval, or None when it is not one."""
        if not isinstance(d, Mapping) or not isinstance(d.get("id"), str) or not d.get("id") or not isinstance(d.get("status"), str):
            return None

        def s(k: str) -> str:
            v = d.get(k)
            return v if isinstance(v, str) else ""

        ra = d.get("retry_after_ms")
        return cls(
            id=d["id"],
            status=d["status"],
            expires_at=s("expires_at"),
            decided_at=s("decided_at"),
            retry_after_ms=int(ra) if isinstance(ra, (int, float)) and not isinstance(ra, bool) else 0,
            raw=dict(d),
        )


def _online(op: str) -> _control.Side:
    plan = _control.current_plan()
    for s in _control.sides(plan):
        if s.name == "online":
            return s
    raise ApprovalError(op, "app approvals live on the organization: " + _control.unavailable_reason(plan), code="no_target")


def _send(op: str, method: str, path: str, body: Any = None) -> _http.Response:
    side = _online(op)
    resp = _http.request(method, _http.join(side.base, path), body=body, headers=dict(side.headers), timeout=side.timeout)
    refusal = resp.plan_refusal()
    if refusal is not None:
        _planrefusal.note(refusal)
    return resp


def _error(op: str, resp: _http.Response) -> ApprovalError:
    code = resp.error_code() or ("transport" if resp.status == 0 else f"http_{resp.status}")
    return ApprovalError(op, resp.describe(), status=resp.status, code=code, plan_refusal=resp.plan_refusal())


def _approval(op: str, resp: _http.Response) -> Approval:
    if not resp.ok:
        raise _error(op, resp)
    a = Approval.from_dict(resp.body)
    if a is None:
        raise ApprovalError(op, "the answer is not an approval", status=resp.status, code="bad_response")
    return a


def _check_id(approval_id: str) -> None:
    if not isinstance(approval_id, str) or not approval_id.strip():
        raise ValueError("name the approval (its id)")


def _body(
    tool: Optional[str],
    args: Optional[Mapping[str, Any]],
    service: Optional[str],
    run_id: Optional[str],
) -> Dict[str, Any]:
    """The bound fields of a call: only those set, the service defaulted to
    the one admit() sends."""
    out: Dict[str, Any] = {}
    if tool:
        out["tool"] = str(tool)
    if args is not None:
        out["args"] = dict(args) if isinstance(args, Mapping) else args
    out["service"] = service or _service_name(os.environ)
    if run_id:
        out["run_id"] = str(run_id)
    return out


def request_approval(
    tool: str,
    args: Optional[Mapping[str, Any]] = None,
    *,
    service: Optional[str] = None,
    run_id: Optional[str] = None,
    reviewer: Optional[str] = None,
    trace_id: Optional[str] = None,
) -> Approval:
    """Park a tool call for a person to approve (``POST /v1/sdk/approvals``),
    with no admission verdict needed. ``service`` defaults to the one
    ``admit()`` sends, ``trace_id`` to the current span's; ``reviewer`` (a
    member id or email) must be on the organization's reviewer list. Returns
    the approval (``pending``); parking the same call again while it is open
    returns the same approval. Raises ``ValueError`` without a tool, else
    ``ApprovalError``."""
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("request_approval names the tool")
    body = _body(tool, args, service, run_id)
    if reviewer:
        body["reviewer"] = str(reviewer)
    trace = trace_id if trace_id is not None else _current_trace_id()
    if trace:
        body["trace_id"] = trace
    return _approval("request approval", _send("request approval", "POST", APPROVALS_PATH, body))


def get_approval(approval_id: str) -> Approval:
    """An approval's state (``GET /v1/sdk/approvals/{id}``). Raises
    ``ApprovalError`` (``not_found`` for an unknown id)."""
    _check_id(approval_id)
    return _approval("get approval", _send("get approval", "GET", f"{APPROVALS_PATH}/{quote(approval_id, safe='')}"))


def wait_for_approval(approval_id: str, timeout: float, *, sleep: Optional[Callable[[float], Any]] = None) -> str:
    """Poll an approval until a person decided it or ``timeout`` seconds
    passed. Between polls it waits the answer's ``retry_after_ms`` (default
    5 s), never past the deadline. Never raises: returns the final status
    (``approved``, ``denied``, ``expired``, ...), ``"timeout"`` while still
    pending at the deadline, ``"not_found"`` for an unknown id (or approvals
    off), or ``"error"`` for any other failure. ``sleep`` (seconds) replaces
    ``time.sleep`` (tests)."""
    try:
        nap = sleep or time.sleep
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            try:
                a = get_approval(approval_id)
            except ApprovalError as exc:
                return WAIT_NOT_FOUND if exc.status == 404 else WAIT_ERROR
            if a.status != "pending":
                return a.status
            left = deadline - time.monotonic()
            if left <= 0:
                return WAIT_TIMEOUT
            wait_ms = a.retry_after_ms if a.retry_after_ms > 0 else DEFAULT_APPROVAL_POLL_MS
            nap(min(wait_ms / 1000.0, left))
    except Exception:  # noqa: BLE001 - never raises into the host
        return WAIT_ERROR


def consume_approval(
    approval_id: str,
    tool: Optional[str] = None,
    args: Optional[Mapping[str, Any]] = None,
    *,
    service: Optional[str] = None,
    run_id: Optional[str] = None,
    text: Optional[str] = None,
) -> Verdict:
    """Present the call again to redeem an approval (``POST
    /v1/sdk/approvals/{id}/consume``) and return the organization's verdict:
    ``allowed`` exactly once for the approved call; otherwise
    ``allowed=False`` with ``approval_status`` ``pending`` (still waiting, or
    a changed argument parked as a new approval with a new ``approval_id``),
    ``denied`` (the reviewer's note in ``reason``), ``expired`` or
    ``invalidated`` (the policy changed). A second use is a verdict too:
    ``decision="deny"``, ``code="approval_already_used"``. ``text`` is the
    message of a message-only admit approval (no tool; hashed by the
    organization, never stored). Raises ``ApprovalError`` for an unknown id,
    a malformed call or no answer."""
    _check_id(approval_id)
    op = "consume approval"
    body = _body(tool, args, service, run_id)
    if text:
        body["text"] = str(text)
    resp = _send(op, "POST", f"{APPROVALS_PATH}/{quote(approval_id, safe='')}/consume", body)
    if resp.status == 409 and resp.error_code() == APPROVAL_ALREADY_USED:
        msg = resp.body.get("message") if isinstance(resp.body, dict) else ""
        return Verdict(
            None,
            allowed=False,
            decision="deny",
            reason=msg if isinstance(msg, str) else "",
            code=APPROVAL_ALREADY_USED,
            approval_id=approval_id,
            approval_status="consumed",
            http_status=resp.status,
        )
    if not resp.ok:
        raise _error(op, resp)
    if not isinstance(resp.body, dict) or not isinstance(resp.body.get("allowed"), bool):
        raise ApprovalError(op, "the answer is not a verdict", status=resp.status, code="bad_response")
    v = Verdict(resp.body)
    v.http_status = resp.status
    return v
