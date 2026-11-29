"""Runs and in-process usage limits (W2-RUN, J3).

An agent run's model requests name their run with two headers
(``run_headers``); an app caps a run in process with ``UsageLimits`` counted
by a ``UsageLimiter``, and can declare the same caps to the AI gateway
(``run_start_body`` / ``start_run``), which only ever lowers the org's or
service's default run caps with them.
"""

from __future__ import annotations

import math
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

RUN_ID_HEADER = "X-SBO-Run-Id"
PARENT_RUN_ID_HEADER = "X-SBO-Parent-Run-Id"

BAD_RUN_ID = "bad_run_id"
BAD_LIMIT = "bad_limit"
BAD_SERVICE = "bad_service"
BAD_RULE = "bad_rule"

ITERATIONS = "iterations"
TOOL_CALLS = "tool_calls"
TOKENS = "tokens"
USD = "usd"
WALL_CLOCK = "wall_clock"

_RUN_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


class RunProblemError(ValueError):
    """A run id, limit, service or tool rule the SDK refused before anything
    was sent. ``problem`` is ``bad_run_id``, ``bad_limit``, ``bad_service``
    or ``bad_rule``."""

    def __init__(self, problem: str, message: str) -> None:
        super().__init__(f"{problem}: {message}")
        self.problem = problem
        self.message = message


def _check_run_ids(run_id: Optional[str], parent_run_id: Optional[str]) -> None:
    if run_id is None:
        if parent_run_id is not None:
            raise RunProblemError(BAD_RUN_ID, "a parent run id needs a run id")
        return
    for what, v in (("run id", run_id), ("parent run id", parent_run_id)):
        if v is None:
            continue
        if not isinstance(v, str) or not _RUN_ID.fullmatch(v):
            raise RunProblemError(BAD_RUN_ID, f"{what} {v!r} must match ^[A-Za-z0-9._:-]{{1,128}}$")
    if parent_run_id == run_id:
        raise RunProblemError(BAD_RUN_ID, f"run {run_id!r} cannot be its own parent")


def run_headers(run_id: Optional[str] = None, parent_run_id: Optional[str] = None) -> Dict[str, str]:
    """The headers a model request names its run with: ``X-SBO-Run-Id``, and
    ``X-SBO-Parent-Run-Id`` when a parent is named; ``{}`` when neither is.
    Each id matches ``^[A-Za-z0-9._:-]{1,128}$``, a parent needs a run and a
    run is never its own parent; anything else raises ``RunProblemError``
    (``bad_run_id``). A header names a run, never a cap."""
    _check_run_ids(run_id, parent_run_id)
    out: Dict[str, str] = {}
    if run_id is not None:
        out[RUN_ID_HEADER] = run_id
    if parent_run_id is not None:
        out[PARENT_RUN_ID_HEADER] = parent_run_id
    return out


def _whole(name: str, v: Any) -> Optional[int]:
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v != int(v) or v <= 0:
        raise RunProblemError(BAD_LIMIT, f"{name} must be a positive whole number, got {v!r}")
    return int(v)


def _positive(name: str, v: Any) -> Optional[float]:
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
        raise RunProblemError(BAD_LIMIT, f"{name} must be a positive number, got {v!r}")
    return float(v)


@dataclass(frozen=True)
class UsageLimits:
    """One run's caps, counted in process by a ``UsageLimiter``. None is
    unlimited; a set limit must be positive (``iterations``, ``tool_calls``
    and ``tokens`` whole), else ``RunProblemError`` (``bad_limit``).

    ``iterations`` caps model requests (declared to the gateway as the run's
    requests cap); ``tool_calls`` is counted in process only and never sent;
    ``tokens`` caps recorded tokens plus the next request's estimate; ``usd``
    the recorded spend; ``wall_clock_seconds`` the elapsed time (declared
    rounded up to whole seconds)."""

    iterations: Optional[int] = None
    tool_calls: Optional[int] = None
    usd: Optional[float] = None
    tokens: Optional[int] = None
    wall_clock_seconds: Optional[float] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "iterations", _whole("iterations", self.iterations))
        object.__setattr__(self, "tool_calls", _whole("tool_calls", self.tool_calls))
        object.__setattr__(self, "usd", _positive("usd", self.usd))
        object.__setattr__(self, "tokens", _whole("tokens", self.tokens))
        object.__setattr__(self, "wall_clock_seconds", _positive("wall_clock_seconds", self.wall_clock_seconds))


class UsageLimitExceeded(RuntimeError):
    """A ``UsageLimiter`` refusing a model request or a tool call. ``limit``
    is ``iterations``, ``tool_calls``, ``tokens``, ``usd`` or ``wall_clock``."""

    def __init__(self, limit: str) -> None:
        super().__init__(f"the run's {limit} limit was reached")
        self.limit = limit


def run_start_body(service: str, run_id: str, parent_run_id: Optional[str] = None, limits: Optional[UsageLimits] = None) -> Dict[str, Any]:
    """The body of ``POST /v1/sdk/runs`` that starts ``run_id`` for
    ``service`` (the SDK key's service) with the caps ``limits`` declares:
    ``requests`` from iterations, ``usd``, ``tokens`` and
    ``wall_clock_seconds`` rounded up to whole seconds, each only when set
    (tool_calls is never sent). ``parent_run_id`` is left out when None.
    Raises ``RunProblemError`` (``bad_service``, ``bad_run_id``)."""
    if not isinstance(service, str) or not service:
        raise RunProblemError(BAD_SERVICE, "a run needs the service it belongs to")
    if run_id is None:
        raise RunProblemError(BAD_RUN_ID, "a run needs a run id")
    _check_run_ids(run_id, parent_run_id)
    lim = limits or UsageLimits()
    caps: Dict[str, Any] = {}
    if lim.iterations is not None:
        caps["requests"] = lim.iterations
    if lim.usd is not None:
        caps["usd"] = lim.usd
    if lim.tokens is not None:
        caps["tokens"] = lim.tokens
    if lim.wall_clock_seconds is not None:
        caps["wall_clock_seconds"] = math.ceil(lim.wall_clock_seconds)
    body: Dict[str, Any] = {"service": service, "run_id": run_id}
    if parent_run_id is not None:
        body["parent_run_id"] = parent_run_id
    body["caps"] = caps
    return body


class UsageLimiter:
    """Counts one run's usage in process against its ``UsageLimits``: call
    ``check_request()`` before each model request, ``record()`` after each
    response and ``check_tool_call()`` before each tool call. ``clock``
    returns seconds (default ``time.monotonic``); the wall clock starts when
    the limiter is created. Thread-safe.

    ``run_id`` / ``parent_run_id`` name the run: ``headers()`` gives the run
    headers for its requests and ``start_body(service)`` the body that
    declares its caps to the gateway."""

    def __init__(
        self,
        limits: Optional[UsageLimits] = None,
        *,
        run_id: Optional[str] = None,
        parent_run_id: Optional[str] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _check_run_ids(run_id, parent_run_id)
        self.limits = limits or UsageLimits()
        self.run_id = run_id
        self.parent_run_id = parent_run_id
        self._clock = clock
        self._start = clock()
        self._lock = threading.Lock()
        self._requests = 0
        self._tool_calls = 0
        self._tokens = 0
        self._usd = 0.0

    def _wall_clock_passed(self) -> bool:
        w = self.limits.wall_clock_seconds
        return w is not None and self._clock() - self._start >= w

    def check_request(self, estimated_tokens: int = 0) -> None:
        """Count a model request estimated at ``estimated_tokens``
        (``count_tokens``), or raise ``UsageLimitExceeded`` naming the first
        limit reached, checked wall_clock, iterations, tokens (recorded plus
        the estimate), usd (recorded spend at the cap); a refused request is
        not counted."""
        lim = self.limits
        with self._lock:
            if self._wall_clock_passed():
                raise UsageLimitExceeded(WALL_CLOCK)
            if lim.iterations is not None and self._requests + 1 > lim.iterations:
                raise UsageLimitExceeded(ITERATIONS)
            if lim.tokens is not None and self._tokens + estimated_tokens > lim.tokens:
                raise UsageLimitExceeded(TOKENS)
            if lim.usd is not None and self._usd >= lim.usd:
                raise UsageLimitExceeded(USD)
            self._requests += 1

    def record(self, tokens: int = 0, usd: float = 0.0) -> None:
        """Add a response's usage."""
        with self._lock:
            self._tokens += tokens
            self._usd += usd

    def check_tool_call(self) -> None:
        """Count a tool call, or raise ``UsageLimitExceeded`` (wall_clock,
        then tool_calls)."""
        with self._lock:
            if self._wall_clock_passed():
                raise UsageLimitExceeded(WALL_CLOCK)
            if self.limits.tool_calls is not None and self._tool_calls + 1 > self.limits.tool_calls:
                raise UsageLimitExceeded(TOOL_CALLS)
            self._tool_calls += 1

    @property
    def usage(self) -> Tuple[int, int, int, float]:
        """(requests, tool calls, tokens, usd) counted so far."""
        with self._lock:
            return self._requests, self._tool_calls, self._tokens, self._usd

    def headers(self) -> Dict[str, str]:
        """The run headers for the limiter's run (``{}`` when it names none)."""
        return run_headers(self.run_id, self.parent_run_id)

    def start_body(self, service: str) -> Dict[str, Any]:
        """``run_start_body`` for the limiter's run and limits."""
        return run_start_body(service, self.run_id, self.parent_run_id, self.limits)  # type: ignore[arg-type]
