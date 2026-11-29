"""Tool guards (W2-RUN, J4): decide, per tool call, whether an agent runs the
tool, in the spirit of Pydantic AI's tool approval.

A rule is a mapping ``{"tool": name or "*", "args": {...} (optional),
"action": "allow" | "block" | "substitute" | "defer" | "retry", "message":
str, "result": any (substitute), "max_retries": int (retry, default 1)}``.
Rules are walked top-down; a rule matches when its tool is the call's tool
name or ``*`` and every key of its ``args`` is in the call's arguments with an
equal JSON value; the first match decides; no match is allow.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

from ._run_limits import BAD_RULE, RunProblemError

ALLOW = "allow"
BLOCK = "block"
SUBSTITUTE = "substitute"
DEFER = "defer"
RETRY = "retry"
RETRY_LIMIT_MESSAGE = "retry limit reached"

_ACTIONS = (ALLOW, BLOCK, SUBSTITUTE, DEFER, RETRY)


def _json_equal(a: Any, b: Any) -> bool:
    """Equality of two JSON values: a bool is never a number, 1 == 1.0."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return float(a) == float(b)
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    return False


@dataclass(frozen=True)
class ToolDecision:
    """A guard's decision on one call. ``message`` is set for block, defer and
    retry (``""`` when the rule has none); ``result`` for substitute."""

    action: str
    message: Optional[str] = None
    result: Any = None


@dataclass(frozen=True)
class _Rule:
    tool: str
    args: Optional[Mapping[str, Any]]
    action: str
    message: str
    result: Any
    max_retries: int

    def matches(self, tool: str, args: Mapping[str, Any]) -> bool:
        if self.tool != "*" and self.tool != tool:
            return False
        for k, want in (self.args or {}).items():
            if k not in args or not _json_equal(args[k], want):
                return False
        return True


class ToolGuardStop(RuntimeError):
    """``ToolGuard.run()`` did not run the tool. ``tool`` is its name and
    ``message`` the rule's message."""

    def __init__(self, tool: str, message: str) -> None:
        super().__init__(f"tool {tool}: {message}" if message else f"tool {tool}")
        self.tool = tool
        self.message = message


class ToolBlocked(ToolGuardStop):
    """The guard blocked the call: hand ``message`` to the model as the
    tool's result."""


class ToolDeferred(ToolGuardStop):
    """The guard deferred the call to the user: ask them, then run the tool
    (or not) yourself."""


class ToolRetry(ToolGuardStop):
    """The guard asks the model to try the call again: hand it ``message``."""


class ToolGuard:
    """Decides, per tool call, whether an agent runs the tool. A rule with an
    empty tool, an action outside the five, a substitute with no ``result``
    key, or a ``max_retries`` below 1 raises ``RunProblemError``
    (``bad_rule``). Thread-safe."""

    def __init__(self, rules: Iterable[Mapping[str, Any]] = ()) -> None:
        self._rules: List[_Rule] = []
        for i, r in enumerate(rules):
            if not isinstance(r, Mapping):
                raise RunProblemError(BAD_RULE, f"rule {i} is not a mapping")
            tool, action = r.get("tool"), r.get("action")
            max_retries = r.get("max_retries", 1)
            if not isinstance(tool, str) or not tool:
                raise RunProblemError(BAD_RULE, f"rule {i}: tool is empty (name a tool or *)")
            if action not in _ACTIONS:
                raise RunProblemError(BAD_RULE, f"rule {i}: unknown action {action!r}")
            if action == SUBSTITUTE and "result" not in r:
                raise RunProblemError(BAD_RULE, f"rule {i}: a substitute rule needs a result")
            if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 1:
                raise RunProblemError(BAD_RULE, f"rule {i}: max_retries must be a whole number of at least 1")
            args = r.get("args")
            if args is not None and not isinstance(args, Mapping):
                raise RunProblemError(BAD_RULE, f"rule {i}: args must be a mapping")
            message = r.get("message") or ""
            self._rules.append(_Rule(tool, args, action, str(message), r.get("result"), max_retries))
        self._lock = threading.Lock()
        self._retries: Dict[str, int] = {}

    def check(self, tool: str, args: Optional[Mapping[str, Any]] = None) -> ToolDecision:
        """The decision on a call of ``tool`` with ``args``. A retry rule
        allows its ``max_retries`` retries per guard and tool name; past them
        the call is blocked with ``retry limit reached``."""
        call_args = args or {}
        for r in self._rules:
            if not r.matches(tool, call_args):
                continue
            if r.action == ALLOW:
                return ToolDecision(ALLOW)
            if r.action == SUBSTITUTE:
                return ToolDecision(SUBSTITUTE, result=r.result)
            if r.action == RETRY:
                with self._lock:
                    n = self._retries.get(tool, 0) + 1
                    self._retries[tool] = n
                if n > r.max_retries:
                    return ToolDecision(BLOCK, RETRY_LIMIT_MESSAGE)
            return ToolDecision(r.action, r.message)
        return ToolDecision(ALLOW)

    def run(self, tool: str, args: Optional[Mapping[str, Any]], fn: Callable[[], Any]) -> Any:
        """Check the call and act on it: allow calls ``fn()`` and returns its
        result; substitute returns the rule's result without calling it;
        block, defer and retry raise ``ToolBlocked``, ``ToolDeferred`` or
        ``ToolRetry`` carrying the message."""
        d = self.check(tool, args)
        if d.action == ALLOW:
            return fn()
        if d.action == SUBSTITUTE:
            return d.result
        if d.action == DEFER:
            raise ToolDeferred(tool, d.message or "")
        if d.action == RETRY:
            raise ToolRetry(tool, d.message or "")
        raise ToolBlocked(tool, d.message or "")
