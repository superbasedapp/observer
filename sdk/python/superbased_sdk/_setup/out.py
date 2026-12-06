"""Setup's output: plain lines for people, or (``--json``) ONE JSON document
on stdout for agents, every phase in its ``phases`` (v1.49.0; before it, one
JSON object per phase), with the people lines on stderr.

Every write passes the secret guard: a value registered with ``Secrets``
(the SDK key, its secret half, the device code, the redeem secret, the key
grant) is replaced before anything is written, so no output, ``--json``
line or log record can carry one (plan 3.5, SDKQS-4). The guard is the
second line of defence: setup never formats a secret in the first place,
and the secrecy test checks that nothing reaches the guard either.

A line for people that is longer than the terminal is folded on spaces
(``wrap``), after the guard, so a console never breaks it inside a word
(AA-14); a JSON line, or a line to a pipe or a file, is written whole.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import textwrap
import threading
from typing import Any, List, Optional, TextIO

REDACTED = "[redacted]"

# A line indented this much (the init line, the Observer installer line) is
# a command a person copies: it is never folded.
COMMAND_INDENT = 4
# Folded lines after the first are indented this much more than the first.
CONTINUATION = "  "
# Narrower than this, folding helps no one: lines are written whole.
MIN_WRAP_WIDTH = 20


def wrap(text: str, width: int) -> str:
    """``text`` folded to ``width`` columns at spaces only: a word, a path or
    an address is never split (one longer than ``width`` keeps a line of its
    own) and a hyphen is not a break. Each line of ``text`` is folded on its
    own; a line indented ``COMMAND_INDENT`` spaces or more is left whole.
    ``width`` below ``MIN_WRAP_WIDTH`` (0: not a terminal): unchanged."""
    if width < MIN_WRAP_WIDTH:
        return text
    out: List[str] = []
    for line in text.split("\n"):
        body = line.lstrip(" ")
        lead = line[: len(line) - len(body)]
        if len(line) <= width or len(lead) >= COMMAND_INDENT:
            out.append(line)
            continue
        out.append(
            textwrap.fill(
                body,
                width=width,
                initial_indent=lead,
                subsequent_indent=lead + CONTINUATION,
                break_long_words=False,
                break_on_hyphens=False,
            )
        )
    return "\n".join(out)


def terminal_width(stream: Any) -> int:
    """The columns a line may fill on ``stream``: its terminal's width less
    one (a line that fills the last column makes some consoles, the Windows
    one among them, add an empty line), or 0 when it is not a terminal."""
    try:
        if not stream.isatty():
            return 0
        return max(0, os.get_terminal_size(stream.fileno()).columns - 1)
    except Exception:  # noqa: BLE001 - no terminal, no folding
        return 0


class Secrets:
    """Values that must never be written (longest first when scrubbing)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: List[str] = []
        self.hits = 0  # how many times the guard had to act (tests assert 0)

    def add(self, *values: Optional[str]) -> None:
        with self._lock:
            for v in values:
                if v and len(v) >= 8 and v not in self._values:
                    self._values.append(v)
                    # The compound's secret half is a secret of its own.
                    if "." in v:
                        half = v.split(".", 1)[1]
                        if len(half) >= 8 and half not in self._values:
                            self._values.append(half)
            self._values.sort(key=len, reverse=True)

    def scrub(self, text: str) -> str:
        with self._lock:
            values = list(self._values)
        for v in values:
            if v in text:
                text = text.replace(v, REDACTED)
                self.hits += 1
        return text


class Output:
    """Where setup writes. ``json_mode``: stdout carries only JSON lines.
    ``width``: the columns people lines are folded to (None: each stream's
    own terminal width, 0 off a terminal)."""

    def __init__(
        self,
        secrets: Secrets,
        *,
        json_mode: bool = False,
        stdout: Optional[TextIO] = None,
        stderr: Optional[TextIO] = None,
        width: Optional[int] = None,
    ) -> None:
        self.secrets = secrets
        self.json_mode = json_mode
        self.stdout = stdout if stdout is not None else sys.stdout
        self.stderr = stderr if stderr is not None else sys.stderr
        self.width = width
        self.events: List[dict] = []
        self._finished = False

    def _write(self, stream: TextIO, text: str, fold: bool = False) -> None:
        try:
            text = self.secrets.scrub(text)  # before folding: the guard sees every value whole
            if fold:
                text = wrap(text, terminal_width(stream) if self.width is None else self.width)
            stream.write(text + "\n")
            stream.flush()
        except Exception:  # noqa: BLE001 - a closed pipe never breaks setup
            pass

    def say(self, text: str = "") -> None:
        """A line for the person (stdout; stderr under --json)."""
        self._write(self.stderr if self.json_mode else self.stdout, text, fold=True)

    def warn(self, text: str, *, fold: bool = True) -> None:
        """A warning for the person (stderr). ``fold`` False writes it as it
        is (a stack trace)."""
        self._write(self.stderr, text, fold=fold)

    def event(self, phase: str, **fields: Any) -> None:
        """One phase's object, kept for the --json document (``finish``)."""
        obj = {"phase": phase}
        obj.update({k: v for k, v in fields.items() if v is not None})
        self.events.append(obj)

    def finish(self, command: str, exit_code: int) -> None:
        """Under --json, write the one document (v1.49.0 lane sdk, CV2-8):
        ``{api_version, command, ok, exit, phases, result, error}``, the same
        shape as the TypeScript SDK's. ``phases`` in the order they ran,
        ``result`` the ``done`` phase's fields, ``error`` the ``error``
        phase's; each null when absent. Written once."""
        if not self.json_mode or self._finished:
            return
        self._finished = True

        def pick(name: str) -> Optional[dict]:
            for e in self.events:
                if e.get("phase") == name:
                    return {k: v for k, v in e.items() if k != "phase"}
            return None

        doc = {
            "api_version": 1,
            "command": command,
            "ok": exit_code == 0,
            "exit": exit_code,
            "phases": self.events,
            "result": pick("done"),
            "error": pick("error"),
        }
        self._write(self.stdout, json.dumps(doc, separators=(",", ":"), ensure_ascii=False, default=str))


class _LogHandler(logging.Handler):
    """The SDK's own log lines during setup (destination warnings and the
    like), written through the guard."""

    def __init__(self, out: Output) -> None:
        super().__init__(logging.WARNING)
        self._out = out

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return
        self._out.warn(msg)


class capture_sdk_logs:
    """Route the ``superbased_sdk`` logger through the guard while setup
    runs (and keep it from reaching the root logger's handlers)."""

    def __init__(self, out: Output) -> None:
        self._handler = _LogHandler(out)
        self._logger = logging.getLogger("superbased_sdk")
        self._propagate = True

    def __enter__(self) -> "capture_sdk_logs":
        self._propagate = self._logger.propagate
        self._logger.addHandler(self._handler)
        self._logger.propagate = False
        return self

    def __exit__(self, *exc: Any) -> None:
        self._logger.removeHandler(self._handler)
        self._logger.propagate = self._propagate
