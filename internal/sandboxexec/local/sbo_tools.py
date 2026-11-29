"""The tool channel of one execute_code run (Observer MCP code mode).

This file is the entry program: the executor starts
``python3 -I -B -u sbo_tools.py main.py``. It makes ``call`` and ``search``
available to main.py (as globals, and as the module ``sbo_tools``), then runs
main.py as ``__main__``. With -I the script's directory is not on sys.path,
so the shim is the entry program rather than an import.

Each call is one length-prefixed JSON frame (4-byte big-endian length, at
most 1 MiB) over the run's own unix socket, keyed with the run's key. The run
has no network: this socket is its only way out, and every tool call over it
is decided and audited by the gateway exactly as a direct call. Stdlib only.
"""

import json
import os
import runpy
import socket
import struct
import sys
import types

_MAX_FRAME = 1 << 20
# Read once and removed from the environment, so a child process the code
# starts does not inherit the key.
_SOCKET = os.environ.pop("SBO_TOOLS_SOCKET", "")
_KEY = os.environ.pop("SBO_TOOLS_KEY", "")
_state = {"conn": None, "id": 0}


class ToolError(Exception):
    """A tool call or search that the gateway refused or that failed.

    ``code`` is the error code (for example ``denied``,
    ``approval_required_in_code_mode`` or ``tool_call_limit``).
    """

    def __init__(self, code, message=""):
        super().__init__(code + (": " + message if message else ""))
        self.code = code
        self.message = message


def _connect():
    if _state["conn"] is None:
        if not _SOCKET or not _KEY:
            raise ToolError("unavailable", "this execution has no tool channel")
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.connect(_SOCKET)
        _state["conn"] = conn
    return _state["conn"]


def _read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ToolError("channel_closed", "the tool channel closed")
        buf += chunk
    return buf


def _drop():
    conn, _state["conn"] = _state["conn"], None
    if conn is not None:
        conn.close()


def _request(frame):
    _state["id"] += 1
    frame["key"] = _KEY
    frame["id"] = _state["id"]
    body = json.dumps(frame, separators=(",", ":")).encode("utf-8")
    if len(body) > _MAX_FRAME:
        raise ToolError("frame_too_large", "the request is over the 1 MiB frame cap")
    conn = _connect()
    try:
        conn.sendall(struct.pack(">I", len(body)) + body)
        (size,) = struct.unpack(">I", _read_exact(conn, 4))
        if size > _MAX_FRAME:
            raise ToolError("frame_too_large", "the answer is over the 1 MiB frame cap")
        answer = json.loads(_read_exact(conn, size).decode("utf-8"))
    except (OSError, ValueError, ToolError):
        _drop()
        raise
    if answer.get("id") != frame["id"]:
        _drop()
        raise ToolError("channel_error", "the answer does not match the request")
    if answer.get("error_code"):
        raise ToolError(answer["error_code"], answer.get("error", ""))
    return answer.get("result")


def call(name, args=None):
    """Call one tool through the gateway and return its tools/call result."""
    if not isinstance(name, str) or not name:
        raise ValueError("call: name must be a non-empty string")
    return _request({"op": "call", "name": name, "args": {} if args is None else args})


def search(query, k=5):
    """Search the tools this execution may call; returns their descriptors."""
    return _request({"op": "search", "query": str(query), "k": int(k)})


def _main():
    if len(sys.argv) < 2:
        sys.stderr.write("usage: sbo_tools.py <program>\n")
        sys.exit(2)
    mod = types.ModuleType("sbo_tools")
    mod.call, mod.search, mod.ToolError = call, search, ToolError
    sys.modules["sbo_tools"] = mod
    program = sys.argv[1]
    sys.argv = sys.argv[1:]
    runpy.run_path(
        program,
        init_globals={"call": call, "search": search, "ToolError": ToolError},
        run_name="__main__",
    )


if __name__ == "__main__":
    _main()
