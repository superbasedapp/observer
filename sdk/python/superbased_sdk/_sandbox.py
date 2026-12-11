"""Sandboxes for your app (beta; the shared cases are
``sdk/contract/sandbox-cases.json``).

Run code your app or its model wrote in a sandbox, not on your machine::

    from superbased_sdk import sandbox

    with sandbox.create(profile="py-data", network="none", ttl=600) as box:
        box.write_files([{"path": "main.py", "content": "print(6 * 7)"}])
        r = box.run(["python3", "main.py"], env={"MODE": "test"})  # the whole result
        with box.run({"code": "print(1)"}, stream=True) as st:      # events as they come
            for ev in st:
                print(ev.type, ev.data)
        out = box.read_file("out.txt")
        box.extend(ttl=900)                                  # a longer life
    # leaving the with block stopped and deleted the box
    one = sandbox.run_code("print(42)")                  # a one-shot box

The API names no backend: a box is an id, a profile a name kept on the
backend, isolation one of ``process``, ``container``, ``userspace_kernel``
or ``hw_vm``, and the network ``none`` (the default) or ``internet``. This
machine's Observer node picks the backend by capability.

Auth: an app token (``sbat1_...``, scope ``sdk:sandbox``) that a person mints
for this one app with ``observer apps sandbox token mint <name>`` (or on the
dashboard). The app reads it from ``SUPERBASED_APP_TOKEN`` or takes it as
``app_token``; an app never mints its own. The token is only ever sent in the
Authorization header, and only to this machine's node (a loopback address).

Every refusal raises :class:`SandboxError` with a closed ``code`` and one
plain sentence in ``message``.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Literal, Mapping, Optional, Sequence, Tuple, Union, overload

SANDBOX_API_VERSION = 1
"""The sandbox wire version."""
SANDBOX_APP_TOKEN_ENV = "SUPERBASED_APP_TOKEN"
"""The environment variable the app token is read from."""
NODE_URL_ENV = "SUPERBASED_NODE_URL"
"""The environment variable the node's address is read from."""
DEFAULT_NODE = "http://127.0.0.1:8081"
"""The node's address when neither the option nor the environment names one."""
SANDBOX_LOCAL_PREFIX = "/api/sdk/sandbox"
"""The node's sandbox routes."""
SANDBOX_SCOPE = "sdk:sandbox"
"""The scope an app token holds for sandboxes."""

CREATE_TIMEOUT = 360.0
"""Seconds a create (and a one-shot run's create) waits: above the node's 5
minutes for a create, so the node, not the SDK, decides it took too long."""
RUN_MARGIN = 60.0
"""Seconds added to a run's wall time for the SDK's own timeout."""
DEFAULT_WALL_MS = 600_000
"""The wall time assumed when a run names none (the node's ceiling)."""

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_BROWSER_HEADERS = ("Origin", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Dest", "Sec-Fetch-User")


class SandboxError(Exception):
    """A refused or failed sandbox call.

    ``code`` is a closed word (the node's error, or one of ``no_app_token``,
    ``node_not_loopback``, ``node_unreachable``, ``sandbox_unsupported``,
    ``timeout``, ``bad_answer``, ``stream_ended`` or ``http_<status>``),
    ``status`` the HTTP status (0 for a client-side refusal, a transport
    failure or a stream's error event) and ``message`` one plain sentence.
    It never carries the app token.
    """

    def __init__(self, code: str, status: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.message = message

    def __repr__(self) -> str:
        return f"SandboxError(code={self.code!r}, status={self.status!r}, message={self.message!r})"


@dataclass(frozen=True)
class SandboxBoxInfo:
    """A box as the node describes it. An absent field is ``""``."""

    id: str
    profile: str = ""
    isolation: str = ""
    network: str = ""
    expires_at: str = ""
    max_expires_at: str = ""
    run_id: str = ""
    backend: str = ""


@dataclass
class SandboxRunResult:
    """What a run ended with. ``outcome`` is ``ok``, ``error``, ``timeout``,
    ``killed`` or ``refused``; ``granted`` and ``used`` carry wire names
    (``wall_ms``, ``output_bytes``)."""

    exit_code: int = -1
    """The command's exit code; -1 when no exit status was read (the run
    never started, or its answer was cut off)."""
    outcome: str = ""
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    granted: Dict[str, int] = field(default_factory=dict)
    used: Dict[str, int] = field(default_factory=dict)
    exec_id: str = ""
    detail: str = ""


@dataclass(frozen=True)
class SandboxRunEvent:
    """One event of a streamed run: ``type`` is ``stdout``, ``stderr`` or
    ``exit`` (the exit event carries ``result``)."""

    type: str
    data: str = ""
    result: Optional[SandboxRunResult] = None


@dataclass(frozen=True)
class SandboxFileContent:
    """A whole file read out of a box: its bytes and ``size``, its byte
    length. A file over the read's maximum is refused with ``too_large``
    (status 413), never cut."""

    data: bytes
    size: int

    def text(self) -> str:
        """The bytes as UTF-8 text (an undecodable byte becomes U+FFFD)."""
        return self.data.decode("utf-8", "replace")


Command = Union[Sequence[str], Mapping[str, str]]
"""A command: an argv list, or ``{"code": ..., "runtime": ...}``."""


def _str(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _nums(v: Any) -> Dict[str, int]:
    if not isinstance(v, dict):
        return {}
    # Limits and measurements are whole numbers (milliseconds, bytes).
    return {k: x for k, x in v.items() if isinstance(x, int) and not isinstance(x, bool)}


def parse_run_result(v: Any) -> SandboxRunResult:
    """A run result from its wire shape (an absent field takes its zero value)."""
    r = v if isinstance(v, dict) else {}
    return SandboxRunResult(
        exit_code=r["exit_code"] if isinstance(r.get("exit_code"), int) and not isinstance(r.get("exit_code"), bool) else -1,
        outcome=_str(r.get("outcome")),
        stdout=_str(r.get("stdout")),
        stderr=_str(r.get("stderr")),
        stdout_truncated=r.get("stdout_truncated") is True,
        stderr_truncated=r.get("stderr_truncated") is True,
        granted=_nums(r.get("granted")),
        used=_nums(r.get("used")),
        exec_id=_str(r.get("exec_id")),
        detail=_str(r.get("detail")),
    )


def _box_info(v: Any) -> SandboxBoxInfo:
    b = v if isinstance(v, dict) else {}
    return SandboxBoxInfo(
        id=_str(b.get("id")),
        profile=_str(b.get("profile")),
        isolation=_str(b.get("isolation")),
        network=_str(b.get("network")),
        expires_at=_str(b.get("expires_at")),
        max_expires_at=_str(b.get("max_expires_at")),
        run_id=_str(b.get("run_id")),
        backend=_str(b.get("backend")),
    )


def _file_wire(f: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"path": f["path"]}
    c = f.get("content")
    if isinstance(c, (bytes, bytearray, memoryview)):
        out["content_b64"] = base64.b64encode(bytes(c)).decode("ascii")
    elif c is not None:
        out["content"] = c
    if f.get("mode") is not None:
        out["mode"] = f["mode"]
    return out


def _limits_wire(limits: Optional[Mapping[str, int]]) -> Optional[Dict[str, int]]:
    if not limits:
        return None
    out = {k: limits[k] for k in ("wall_ms", "output_bytes") if limits.get(k) is not None}
    return out or None


def _env_wire(env: Optional[Mapping[str, str]]) -> Optional[Dict[str, str]]:
    """The run's environment for the body (None when empty); a name that is
    empty or holds ``=`` or NUL, or a value that is not a string, raises
    ``bad_request`` before any call."""
    if not env:
        return None
    out: Dict[str, str] = {}
    for k, v in env.items():
        if not isinstance(k, str) or not k or "=" in k or "\x00" in k or not isinstance(v, str) or "\x00" in v:
            raise SandboxError("bad_request", 0, f"The environment name {k!r} is not one a command can take.")
        out[k] = v
    return out


def _run_timeout(limits: Optional[Mapping[str, int]]) -> float:
    """The SDK's timeout for a run: its wall time plus a margin."""
    wall = (limits or {}).get("wall_ms") or DEFAULT_WALL_MS
    return wall / 1000.0 + RUN_MARGIN


def _create_wire(
    profile: Optional[str] = None,
    min_isolation: Optional[str] = None,
    network: Optional[str] = None,
    ttl: Optional[int] = None,
    run_id: Optional[str] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in (("profile", profile), ("min_isolation", min_isolation), ("network", network), ("ttl_seconds", ttl), ("run_id", run_id)):
        if v is not None:
            out[k] = v
    return out


def check_node(node: str) -> str:
    """The node's base URL (no trailing slash) when it is this machine.

    The host must be exactly ``127.0.0.1``, ``::1`` (``[::1]``) or
    ``localhost`` and the scheme ``http`` or ``https``; anything else raises
    :class:`SandboxError` ``node_not_loopback`` (status 0), so the app token
    never leaves this machine.
    """
    refused = SandboxError(
        "node_not_loopback",
        0,
        "The sandbox node must be this machine (127.0.0.1, ::1 or localhost over http or https); "
        "set SUPERBASED_NODE_URL to this machine's Observer node.",
    )
    try:
        u = urllib.parse.urlsplit(node.strip())
        host = (u.hostname or "").lower()
        u.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError:
        raise refused from None
    if u.scheme.lower() not in ("http", "https") or host not in _LOOPBACK_HOSTS or u.username is not None or u.password is not None:
        raise refused
    if u.query or u.fragment:
        raise refused
    return urllib.parse.urlunsplit((u.scheme.lower(), u.netloc, u.path.rstrip("/"), "", ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is never followed: the token goes only to the node named."""

    def redirect_request(self, *a: Any, **k: Any) -> None:
        return None


# Never through an HTTP(S)_PROXY from the environment: the node is this
# machine, and the token must not reach a proxy.
_opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))


class SandboxClient:
    """A sandbox client over this machine's Observer node.

    ``node_url`` defaults to ``SUPERBASED_NODE_URL``, else
    ``http://127.0.0.1:8081``; ``app_token`` to ``SUPERBASED_APP_TOKEN``.
    ``timeout`` (seconds) bounds the calls that are neither a create nor a
    run; a create waits at least ``CREATE_TIMEOUT`` (6 minutes) and a run its
    ``wall_ms`` (600000 when not given) plus ``RUN_MARGIN`` (60 s). When the
    SDK's own timeout fires the error is ``timeout``, never
    ``node_unreachable``. Both are resolved on each call, and a missing token or
    a node that is not this machine is refused before any network call.
    """

    def __init__(self, *, node_url: Optional[str] = None, app_token: Optional[str] = None, timeout: float = 120.0) -> None:
        self.node_url = node_url
        self._app_token = app_token
        self.timeout = timeout

    def __repr__(self) -> str:
        return f"SandboxClient(node_url={self.node_url!r}, timeout={self.timeout!r})"

    # -- transport -------------------------------------------------------------

    def _where(self) -> Tuple[str, str]:
        token = (self._app_token if self._app_token is not None else os.environ.get(SANDBOX_APP_TOKEN_ENV, "")).strip()
        if not token:
            raise SandboxError(
                "no_app_token",
                0,
                "This app has no app token: a person mints one with `observer apps sandbox token mint <name>` "
                f"and the app reads it from {SANDBOX_APP_TOKEN_ENV}.",
            )
        node = (self.node_url or "").strip() or os.environ.get(NODE_URL_ENV, "").strip() or DEFAULT_NODE
        return check_node(node), token

    def _open(self, method: str, path: str, body: Any, timeout: Optional[float]) -> Tuple[Any, str]:
        base, token = self._where()
        headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            return _opener.open(req, timeout=timeout), base
        except urllib.error.HTTPError as e:
            try:
                raw = e.read() or b""
            except Exception:  # noqa: BLE001
                raw = b""
            raise _answer_error(e.code, raw, base) from None
        except (socket.timeout, TimeoutError):
            raise SandboxError("timeout", 0, f"The sandbox node at {base} did not answer in time.") from None
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            if isinstance(reason, (socket.timeout, TimeoutError)):
                raise SandboxError("timeout", 0, f"The sandbox node at {base} did not answer in time.") from None
            raise SandboxError(
                "node_unreachable",
                0,
                f"Observer's node at {base} did not answer. Start Observer with `observer start`.",
            ) from None

    def _json(self, method: str, path: str, body: Any = None, *, timeout: Optional[float] = None) -> Dict[str, Any]:
        resp, base = self._open(method, SANDBOX_LOCAL_PREFIX + path, body, self.timeout if timeout is None else timeout)
        try:
            with resp:
                raw = resp.read()
                status = resp.status
        except (socket.timeout, TimeoutError):
            raise SandboxError("timeout", 0, f"The sandbox node at {base} did not answer in time.") from None
        except (OSError, http.client.HTTPException):
            raise SandboxError("node_unreachable", 0, f"Observer's node at {base} stopped answering. Start Observer with `observer start`.") from None
        if status < 200 or status >= 300:
            raise _answer_error(status, raw, base)
        try:
            out = json.loads(raw or b"{}")
        except ValueError:
            raise SandboxError("bad_answer", status, "The sandbox answer is not JSON.") from None
        return out if isinstance(out, dict) else {}

    @staticmethod
    def _box_path(box_id: str, rest: str = "") -> str:
        return "/boxes/" + urllib.parse.quote(box_id, safe="") + rest

    @staticmethod
    def _exec_body(cmd: Command, stream: bool, limits: Optional[Mapping[str, int]], env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        if isinstance(cmd, Mapping):
            body: Dict[str, Any] = {"code": cmd["code"]}
            if cmd.get("runtime") is not None:
                body["runtime"] = cmd["runtime"]
        elif isinstance(cmd, str):
            raise TypeError("run() takes an argv list or {'code': ..., 'runtime': ...}, not a string")
        else:
            body = {"argv": list(cmd)}
        e = _env_wire(env)
        if e:
            body["env"] = e
        if stream:
            body["stream"] = True
        lim = _limits_wire(limits)
        if lim:
            body["limits"] = lim
        return body

    # -- the API ---------------------------------------------------------------

    def status(self) -> Dict[str, Any]:
        """Where this app stands on the node: its status, backend, quota and lifetime (the node's answer)."""
        return self._json("GET", "/status")

    def create(
        self,
        *,
        profile: Optional[str] = None,
        min_isolation: Optional[str] = None,
        network: Optional[str] = None,
        ttl: Optional[int] = None,
        run_id: Optional[str] = None,
    ) -> "SandboxBox":
        """Creates a box. Every option is optional; one not passed is not sent
        (the node's default applies). ``ttl`` is the box's lifetime in seconds."""
        b = self._json("POST", "/boxes", _create_wire(profile, min_isolation, network, ttl, run_id), timeout=max(CREATE_TIMEOUT, self.timeout))
        return SandboxBox(self, _box_info(b.get("box")))

    def box(self, box_id: str) -> "SandboxBox":
        """A handle on a box created earlier (by id); no call is made."""
        return SandboxBox(self, SandboxBoxInfo(id=box_id))

    def run_code(
        self,
        code: str,
        *,
        runtime: Optional[str] = None,
        files: Optional[Sequence[Mapping[str, Any]]] = None,
        limits: Optional[Mapping[str, int]] = None,
        env: Optional[Mapping[str, str]] = None,
        profile: Optional[str] = None,
        min_isolation: Optional[str] = None,
        network: Optional[str] = None,
        ttl: Optional[int] = None,
        run_id: Optional[str] = None,
    ) -> SandboxRunResult:
        """Runs one piece of code in a one-shot box (the node creates, uses and
        deletes it). ``env`` is extra environment for the code."""
        body: Dict[str, Any] = {"code": code}
        if runtime is not None:
            body["runtime"] = runtime
        body.update(_create_wire(profile, min_isolation, network, ttl, run_id))
        if files:
            body["files"] = [_file_wire(f) for f in files]
        lim = _limits_wire(limits)
        if lim:
            body["limits"] = lim
        e = _env_wire(env)
        if e:
            body["env"] = e
        b = self._json("POST", "/run", body, timeout=CREATE_TIMEOUT + _run_timeout(limits))
        return parse_run_result(b.get("result"))

    # -- box calls (through SandboxBox) -----------------------------------------------

    def _extend(self, box_id: str, ttl: Optional[int]) -> SandboxBoxInfo:
        body: Dict[str, Any] = {} if ttl is None else {"ttl_seconds": ttl}
        b = self._json("POST", self._box_path(box_id, "/extend"), body)
        return _box_info(b.get("box"))

    def _stream(self, box_id: str, cmd: Command, limits: Optional[Mapping[str, int]], env: Optional[Mapping[str, str]]) -> "SandboxRunStream":
        body = self._exec_body(cmd, True, limits, env)
        resp, base = self._open("POST", SANDBOX_LOCAL_PREFIX + self._box_path(box_id, "/exec"), body, _run_timeout(limits))
        status = getattr(resp, "status", 200)
        if status < 200 or status >= 300:
            with resp:
                raise _answer_error(status, resp.read() or b"", base)
        return SandboxRunStream(resp, base)


def _answer_error(status: int, raw: bytes, base: str) -> SandboxError:
    text = raw.decode("utf-8", "replace")
    try:
        b = json.loads(text)
    except ValueError:
        b = None
    if isinstance(b, dict) and isinstance(b.get("error"), str):
        return SandboxError(b["error"], status, _str(b.get("message")))
    if status == 404:
        return SandboxError(
            "sandbox_unsupported",
            404,
            f"The node at {base} has no sandbox routes: an older Observer or a build without the apps.sandbox component.",
        )
    return SandboxError(f"http_{status}", status, text.strip()[:500])


class SandboxRunStream:
    """A streamed run: iterate it for its events (stdout, stderr, then exit);
    ``result`` is set at the exit. An error event raises :class:`SandboxError`
    (status 0); so does a stream that breaks (``node_unreachable``), times
    out (``timeout``) or ends before its exit (``stream_ended``), and then
    ``result`` holds what was read with ``exit_code`` -1. Iterate it once;
    :meth:`close` (or leaving a ``with`` block) stops reading and drops the
    request, which stops the run on the node."""

    def __init__(self, resp: Any, base: str = "") -> None:
        self._resp = resp
        self._base = base
        self._closed = False
        self.result: Optional[SandboxRunResult] = None

    def close(self) -> None:
        """Stops reading the run and closes its request (idempotent)."""
        if not self._closed:
            self._closed = True
            try:
                self._resp.close()
            except Exception:  # noqa: BLE001 - closing never raises
                pass

    def __enter__(self) -> "SandboxRunStream":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def __iter__(self) -> Iterator[SandboxRunEvent]:
        out: List[str] = []
        err: List[str] = []

        def failed(e: SandboxError) -> SandboxError:
            self.result = SandboxRunResult(exit_code=-1, outcome="error", stdout="".join(out), stderr="".join(err), detail=e.message)
            return e

        try:
            lines = iter(self._resp)
            while True:
                try:
                    raw = next(lines)
                except StopIteration:
                    break
                except (socket.timeout, TimeoutError):
                    raise failed(SandboxError("timeout", 0, f"The run's stream from {self._base} stopped within the SDK's timeout.")) from None
                except (OSError, http.client.HTTPException, ValueError):
                    if self._closed:
                        return
                    raise failed(SandboxError("node_unreachable", 0, f"The run's stream from Observer's node at {self._base} broke.")) from None
                line = raw.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    raise failed(SandboxError("bad_answer", 0, "A line of the run's stream is not JSON.")) from None
                if not isinstance(ev, dict):
                    continue
                t = _str(ev.get("type"))
                if t in ("stdout", "stderr"):
                    data = _str(ev.get("data"))
                    (out if t == "stdout" else err).append(data)
                    yield SandboxRunEvent(type=t, data=data)
                elif t == "exit":
                    r = parse_run_result(ev.get("result"))
                    r.stdout = r.stdout or "".join(out)
                    r.stderr = r.stderr or "".join(err)
                    self.result = r
                    yield SandboxRunEvent(type="exit", data="", result=r)
                    return
                elif t == "error":
                    raise failed(SandboxError(_str(ev.get("error")) or "error", 0, _str(ev.get("message"))))
            if self._closed:
                return
            raise failed(SandboxError("stream_ended", 0, "The run's stream ended before its exit."))
        finally:
            self.close()


class SandboxBox:
    """A box: write files, run, read files, extend its life, stop.

    A box is a context manager: ``with sandbox.create() as box:`` stops and
    deletes it when the block ends (an error from that stop is raised only
    when the block itself did not raise)."""

    def __init__(self, client: SandboxClient, info: SandboxBoxInfo) -> None:
        self._c = client
        self.info = info
        self._stopped = False

    def __enter__(self) -> "SandboxBox":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            self.stop()
        except SandboxError:
            if exc_type is None:
                raise

    def __repr__(self) -> str:
        return f"SandboxBox({self.info!r})"

    @property
    def id(self) -> str:
        """The box's id."""
        return self.info.id

    def write_files(self, files: Sequence[Mapping[str, Any]]) -> int:
        """Writes files (``{"path", "content": str | bytes, "mode"}``) into the
        box's workspace: text is sent as ``content``, bytes as ``content_b64``.
        Answers how many were written."""
        b = self._c._json("PUT", self._c._box_path(self.id, "/files"), {"files": [_file_wire(f) for f in files]})
        return _int(b.get("written"))

    def read_file(self, path: str, max: Optional[int] = None) -> SandboxFileContent:  # noqa: A002 - the contract's name
        """Reads a whole file out of the box. ``max`` (the node's default when
        not given: 4 MiB, also its ceiling) bounds it: a larger file raises
        :class:`SandboxError` ``too_large`` (status 413), never a cut file."""
        q = {"path": path}
        if max is not None:
            q["max"] = str(max)
        b = self._c._json("GET", self._c._box_path(self.id, "/files?" + urllib.parse.urlencode(q)))
        try:
            data = base64.b64decode(_str(b.get("content_b64")), validate=True)
        except ValueError:
            raise SandboxError("bad_answer", 200, "The file's content is not base64.") from None
        return SandboxFileContent(data=data, size=_int(b.get("size")) or len(data))

    @overload
    def run(
        self, cmd: Command, *, stream: Literal[False] = ..., limits: Optional[Mapping[str, int]] = ..., env: Optional[Mapping[str, str]] = ...
    ) -> SandboxRunResult: ...

    @overload
    def run(
        self, cmd: Command, *, stream: Literal[True], limits: Optional[Mapping[str, int]] = ..., env: Optional[Mapping[str, str]] = ...
    ) -> SandboxRunStream: ...

    def run(
        self, cmd: Command, *, stream: bool = False, limits: Optional[Mapping[str, int]] = None, env: Optional[Mapping[str, str]] = None
    ) -> Union[SandboxRunResult, SandboxRunStream]:
        """Runs an argv list or ``{"code", "runtime"}`` in the box: the whole
        result, or with ``stream=True`` a :class:`SandboxRunStream` of events.
        ``limits`` may lower ``wall_ms`` and ``output_bytes``; ``env`` is
        extra environment for the command. A box gone in the meantime raises
        ``not_found`` (status 404)."""
        if stream:
            return self._c._stream(self.id, cmd, limits, env)
        body = self._c._exec_body(cmd, False, limits, env)
        b = self._c._json("POST", self._c._box_path(self.id, "/exec"), body, timeout=_run_timeout(limits))
        return parse_run_result(b.get("result"))

    def extend(self, ttl: Optional[int] = None) -> SandboxBoxInfo:
        """Extends the box's life by ``ttl`` seconds (the node's default when
        not passed), up to its longest life (``max_expires_at``; past it the
        node refuses with ``lifetime_cap``). Answers the box's new info and
        updates :attr:`info`."""
        self.info = self._c._extend(self.id, ttl)
        return self.info

    def stop(self) -> bool:
        """Stops and deletes the box. Answers whether the node deleted it; a
        second stop sends nothing and answers False."""
        if self._stopped:
            return False
        b = self._c._json("DELETE", self._c._box_path(self.id))
        self._stopped = True
        return b.get("deleted") is True


class _Default:
    """The default sandbox client: this machine's node, the token from
    ``SUPERBASED_APP_TOKEN`` (both read on each call)."""

    def create(
        self,
        *,
        profile: Optional[str] = None,
        min_isolation: Optional[str] = None,
        network: Optional[str] = None,
        ttl: Optional[int] = None,
        run_id: Optional[str] = None,
    ) -> SandboxBox:
        """Creates a box (see :meth:`SandboxClient.create`)."""
        return SandboxClient().create(profile=profile, min_isolation=min_isolation, network=network, ttl=ttl, run_id=run_id)

    def run_code(
        self,
        code: str,
        *,
        runtime: Optional[str] = None,
        files: Optional[Sequence[Mapping[str, Any]]] = None,
        limits: Optional[Mapping[str, int]] = None,
        env: Optional[Mapping[str, str]] = None,
        profile: Optional[str] = None,
        min_isolation: Optional[str] = None,
        network: Optional[str] = None,
        ttl: Optional[int] = None,
        run_id: Optional[str] = None,
    ) -> SandboxRunResult:
        """Runs one piece of code in a one-shot box (see :meth:`SandboxClient.run_code`)."""
        return SandboxClient().run_code(
            code, runtime=runtime, files=files, limits=limits, env=env, profile=profile,
            min_isolation=min_isolation, network=network, ttl=ttl, run_id=run_id,
        )

    def status(self) -> Dict[str, Any]:
        """Where this app stands (see :meth:`SandboxClient.status`)."""
        return SandboxClient().status()

    def box(self, box_id: str) -> SandboxBox:
        """A handle on a box created earlier (see :meth:`SandboxClient.box`)."""
        return SandboxClient().box(box_id)

    def with_options(self, *, node_url: Optional[str] = None, app_token: Optional[str] = None, timeout: float = 120.0) -> SandboxClient:
        """A client with other options (node, token, timeout)."""
        return SandboxClient(node_url=node_url, app_token=app_token, timeout=timeout)

    def __repr__(self) -> str:
        return "sandbox"


sandbox = _Default()
"""The default sandbox client: ``sandbox.create()``, ``sandbox.run_code()``,
``sandbox.status()``, ``sandbox.box(id)``, ``sandbox.with_options(...)``."""
