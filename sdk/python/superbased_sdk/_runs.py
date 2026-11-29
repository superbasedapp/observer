"""Run control over the SDK control API (W2-RUN): start a run with the caps the
app declares, kill a run (and every run below it), read a run. Runs live on
the organization's AI gateway only (``/v1/sdk/runs``, the SDK key), never on
the machine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import quote

from . import _control, _http, _planrefusal
from ._run_limits import BAD_SERVICE, RunProblemError, _check_run_ids, run_start_body

OPEN = "open"
KILLED = "killed"
EXPIRED = "expired"


class RunControlError(RuntimeError):
    """A run control call that did not succeed: no organization destination,
    no answer, or a refusal. ``status`` is 0 when there was no HTTP answer;
    ``code`` the control API's error code; ``plan_refusal`` the org's plan
    refusal when there is one."""

    def __init__(self, op: str, message: str, *, status: int = 0, code: str = "", plan_refusal: Any = None) -> None:
        super().__init__(f"{op}: {message}")
        self.op = op
        self.status = status
        self.code = code
        self.plan_refusal = plan_refusal


@dataclass(frozen=True)
class RunView:
    """A run as the organization's AI gateway holds it. ``caps`` are the
    effective caps (``requests``, ``usd``, ``tokens``, ``wall_clock_seconds``;
    None is unlimited), ``used`` (``requests``, ``usd``, ``tokens``) and
    ``held`` (``usd``, ``tokens``) its usage; times are RFC 3339 text (None
    when unset); ``state`` is ``open``, ``killed`` or ``expired``. ``raw`` is
    the answer as decoded."""

    run_id: str
    parent_run_id: Optional[str]
    service: str
    depth: int
    caps: Dict[str, Any]
    used: Dict[str, Any]
    held: Dict[str, Any]
    started_at: Optional[str]
    deadline_at: Optional[str]
    killed_at: Optional[str]
    kill_reason: Optional[str]
    state: str
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "RunView":
        def obj(k: str) -> Dict[str, Any]:
            v = d.get(k)
            return dict(v) if isinstance(v, Mapping) else {}

        return cls(
            run_id=str(d.get("run_id") or ""),
            parent_run_id=d.get("parent_run_id"),
            service=str(d.get("service") or ""),
            depth=int(d.get("depth") or 0),
            caps=obj("caps"),
            used=obj("used"),
            held=obj("held"),
            started_at=d.get("started_at"),
            deadline_at=d.get("deadline_at"),
            killed_at=d.get("killed_at"),
            kill_reason=d.get("kill_reason"),
            state=str(d.get("state") or ""),
            raw=dict(d),
        )


def _online(op: str) -> _control.Side:
    plan = _control.current_plan()
    for s in _control.sides(plan):
        if s.name == "online":
            return s
    raise RunControlError(op, "runs need the organization destination: " + _control.unavailable_reason(plan))


def _call(op: str, method: str, path: str, key: str, *, body: Any = None, query: Optional[Mapping[str, Any]] = None) -> Any:
    side = _online(op)
    resp = _http.request(method, _http.join(side.base, path, query), body=body, headers=dict(side.headers), timeout=side.timeout)
    if not resp.ok:
        refusal = resp.plan_refusal()
        if refusal is not None:
            _planrefusal.note(refusal)
        raise RunControlError(op, resp.describe(), status=resp.status, code=resp.error_code(), plan_refusal=refusal)
    if not isinstance(resp.body, dict) or key not in resp.body:
        raise RunControlError(op, f"the answer has no {key!r}", status=resp.status)
    return resp.body[key]


def _check(service: str, run_id: str) -> None:
    if not isinstance(service, str) or not service:
        raise RunProblemError(BAD_SERVICE, "a run needs the service it belongs to")
    _check_run_ids(run_id, None)


def start_run(body: Mapping[str, Any]) -> RunView:
    """Start a run on the organization's AI gateway (``POST /v1/sdk/runs``)
    with the body ``run_start_body`` (or ``UsageLimiter.start_body``) built.
    Declared caps only lower the server's defaults. Raises
    ``RunControlError`` or ``RunProblemError``."""
    run_start_body(body.get("service"), body.get("run_id"), body.get("parent_run_id"))  # type: ignore[arg-type]
    run = _call("start run", "POST", "/v1/sdk/runs", "run", body=dict(body))
    if not isinstance(run, Mapping):
        raise RunControlError("start run", "the answer's run is not an object")
    return RunView.from_dict(run)


def kill_run(service: str, run_id: str, reason: str = "") -> List[str]:
    """Kill ``run_id`` of ``service`` and every run below it; later requests
    naming any of them are refused (409 ``run_killed``). Returns the killed
    run ids."""
    _check(service, run_id)
    killed = _call("kill run", "POST", f"/v1/sdk/runs/{quote(run_id, safe='')}/kill", "killed", body={"service": service, "reason": reason})
    if not isinstance(killed, list):
        raise RunControlError("kill run", "the answer's killed is not a list")
    return [str(k) for k in killed]


def get_run(service: str, run_id: str) -> RunView:
    """``run_id`` of ``service`` as the gateway holds it."""
    _check(service, run_id)
    run = _call("get run", "GET", f"/v1/sdk/runs/{quote(run_id, safe='')}", "run", query={"service": service})
    if not isinstance(run, Mapping):
        raise RunControlError("get run", "the answer's run is not an object")
    return RunView.from_dict(run)
