"""Sandboxes for your app: every entry of sdk/contract/sandbox-cases.json
(cases, node_checks, client_errors) through the sandbox client against a
stub node, plus the token rules (only in the Authorization header, never in
an error, a repr or a URL)."""

import base64
import json
import os
from urllib.parse import parse_qsl, urlsplit

import pytest

import superbased_sdk as sb
from superbased_sdk import _sandbox

CASES = os.path.join(os.path.dirname(__file__), "..", "..", "contract", "sandbox-cases.json")


def _load():
    if not os.path.exists(CASES):
        return None
    with open(CASES, encoding="utf-8") as f:
        return json.load(f)


C = _load()
pytestmark = pytest.mark.skipif(C is None, reason="sdk/contract is not present (an sdist)")
BROWSER_HEADERS = ("Origin", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Dest", "Sec-Fetch-User")


def _hdr(req, name):
    return {k.lower(): v for k, v in req["headers"].items()}.get(name.lower())


def _files(fs):
    out = []
    for f in fs or []:
        if "bytes_b64" in f:
            out.append({"path": f["path"], "content": base64.b64decode(f["bytes_b64"])})
        else:
            out.append({"path": f["path"], "content": f["content"]})
    return out


def _box(i):
    return {
        "id": i.id, "profile": i.profile, "isolation": i.isolation, "network": i.network,
        "expires_at": i.expires_at, "max_expires_at": i.max_expires_at, "run_id": i.run_id, "backend": i.backend,
    }


def _run(r):
    return {
        "exit_code": r.exit_code, "outcome": r.outcome, "stdout": r.stdout, "stderr": r.stderr,
        "stdout_truncated": r.stdout_truncated, "stderr_truncated": r.stderr_truncated,
        "granted": r.granted, "used": r.used, "exec_id": r.exec_id, "detail": r.detail,
    }


def _create_kw(a):
    m = {"profile": "profile", "minIsolation": "min_isolation", "network": "network", "ttl": "ttl", "runId": "run_id"}
    return {m[k]: v for k, v in a.items() if k in m}


def _perform(client, call):
    """Runs one contract call; answers {"result"} in wire names, {"error"}, and a stream's events."""
    a, o = call.get("args", {}), call.get("options", {})
    try:
        op = call["op"]
        if op == "status":
            r = client.status()
            return {"result": {k: r.get(k) for k in ("app_id", "status", "backend", "quota")}}
        if op == "create":
            return {"result": _box(client.create(**_create_kw(a)).info)}
        if op == "extend":
            box = client.box(call["box"])
            info = box.extend(**({"ttl": a["ttl"]} if "ttl" in a else {}))
            assert box.info == info, "extend updates the box's info"
            return {"result": _box(info)}
        if op == "writeFiles":
            return {"result": {"written": client.box(call["box"]).write_files(_files(a["files"]))}}
        if op == "readFile":
            r = client.box(call["box"]).read_file(a["path"], a.get("max"))
            return {"result": {"content_b64": base64.b64encode(r.data).decode(), "size": r.size}}
        if op == "run":
            cmd = a["argv"] if "argv" in a else {"code": a["code"], "runtime": a.get("runtime")}
            if not o.get("stream"):
                return {"result": _run(client.box(call["box"]).run(cmd, limits=o.get("limits"), env=o.get("env")))}
            st = client.box(call["box"]).run(cmd, stream=True, limits=o.get("limits"), env=o.get("env"))
            events = [{"type": ev.type, "data": ev.data} for ev in st]
            return {"events": events, "result": _run(st.result)}
        if op == "stop":
            return {"result": {"deleted": client.box(call["box"]).stop()}}
        if op == "runCode":
            kw = _create_kw(a)
            return {"result": _run(client.run_code(a["code"], runtime=a.get("runtime"), files=_files(a.get("files")) or None, limits=a.get("limits"), **kw))}
    except sb.SandboxError as e:
        assert C["token"] not in str(e) and C["token"] not in repr(e) and C["token"] not in e.message
        return {"error": {"code": e.code, "status": e.status, "message": e.message}}
    raise AssertionError(f"unknown op {call['op']}")


def _answer(stub, c):
    r = c["response"]
    method, path = c["request"]["method"], c["request"]["path"]
    if "ndjson" in r:
        body = ("\n".join(json.dumps(x) for x in r["ndjson"]) + "\n").encode()
        stub.route(method, path, status=r["status"], body=body, headers={"Content-Type": "application/x-ndjson"})
    elif isinstance(r["body"], str):
        stub.route(method, path, status=r["status"], body=r["body"].encode(), headers={"Content-Type": "text/plain"})
    else:
        stub.route(method, path, status=r["status"], body=r["body"], headers={"Content-Type": "application/json"})


@pytest.mark.parametrize("case", (C or {}).get("cases", []), ids=lambda c: c["name"])
def test_sandbox_contract_case(stub, case):
    _answer(stub, case)
    client = sb.SandboxClient(node_url=stub.url, app_token=C["token"])
    got = _perform(client, case["call"])
    assert len(stub.requests) == 1
    req = stub.requests[0]
    want = case["request"]
    assert req["method"] == want["method"]
    u = urlsplit(req["path"])
    assert u.path == want["path"]
    if "query" in want:
        assert dict(parse_qsl(u.query)) == want["query"]
    else:
        assert u.query == ""
    if "body" in want:
        assert req["body"] == want["body"]
    else:
        assert req["raw"] == b""
    assert _hdr(req, "Authorization") == "Bearer " + C["token"]
    # The token rides only in the Authorization header.
    assert C["token"] not in req["path"]
    assert C["token"].encode() not in req["raw"]
    for k, v in req["headers"].items():
        if k.lower() != "authorization":
            assert C["token"] not in v, k
    for h in BROWSER_HEADERS:
        assert _hdr(req, h) is None, h
    exp = case["expect"]
    if "error" in exp:
        e = got.get("error")
        assert e is not None, got
        for k, v in exp["error"].items():
            assert e[k] == v, (k, e)
        if exp["error"]["code"] == "sandbox_unsupported":
            assert stub.url in e["message"] and "apps.sandbox" in e["message"]
    else:
        assert got.get("result") == exp["result"]
    if "events" in exp:
        assert got["events"] == exp["events"]


@pytest.mark.parametrize("check", (C or {}).get("node_checks", []), ids=lambda c: c["node"])
def test_sandbox_node_check(check, monkeypatch):
    if check["ok"]:
        assert _sandbox.check_node(check["node"]).startswith(check["node"].split("://", 1)[0])
        return
    with pytest.raises(sb.SandboxError) as ei:
        _sandbox.check_node(check["node"])
    assert (ei.value.code, ei.value.status) == ("node_not_loopback", 0)
    # Through the client too: refused before any call, from the option and from the environment.
    with pytest.raises(sb.SandboxError) as ei:
        sb.SandboxClient(node_url=check["node"], app_token=C["token"]).status()
    assert ei.value.code == "node_not_loopback"
    monkeypatch.setenv("SUPERBASED_NODE_URL", check["node"])
    monkeypatch.setenv(sb.SANDBOX_APP_TOKEN_ENV, C["token"])
    with pytest.raises(sb.SandboxError) as ei:
        sb.sandbox.create()
    assert ei.value.code == "node_not_loopback"
    assert C["token"] not in str(ei.value)


@pytest.mark.parametrize("ce", (C or {}).get("client_errors", []), ids=lambda c: c["name"])
def test_sandbox_client_error(ce):
    client = sb.SandboxClient(node_url=ce["node"], app_token=ce["token"])
    with pytest.raises(sb.SandboxError) as ei:
        client.status()
    e = ei.value
    for k, v in ce["expect"]["error"].items():
        assert getattr(e, k) == v, (k, e)
    if ce["token"]:
        assert ce["token"] not in str(e) and ce["token"] not in repr(e)
    if e.code == "node_unreachable":
        assert ce["node"] in e.message and "observer start" in e.message


def test_sandbox_no_token_sends_nothing(stub):
    with pytest.raises(sb.SandboxError) as ei:
        sb.SandboxClient(node_url=stub.url).create()
    assert (ei.value.code, ei.value.status) == ("no_app_token", 0)
    assert "observer apps sandbox token mint" in ei.value.message
    assert stub.requests == []


def test_sandbox_unreachable_names_node_and_not_token(dead_url):
    with pytest.raises(sb.SandboxError) as ei:
        sb.SandboxClient(node_url=dead_url, app_token=C["token"]).create(profile="x")
    e = ei.value
    assert (e.code, e.status) == ("node_unreachable", 0)
    assert dead_url in e.message and "`observer start`" in e.message
    assert C["token"] not in str(e) and C["token"] not in repr(e)


def test_sandbox_token_and_node_from_env(stub, monkeypatch):
    monkeypatch.setenv("SUPERBASED_NODE_URL", stub.url)
    monkeypatch.setenv(sb.SANDBOX_APP_TOKEN_ENV, C["token"])
    stub.route("POST", "/api/sdk/sandbox/boxes", status=201, body={"box": {"id": "sbx-env", "network": "none"}})
    assert sb.sandbox.create().id == "sbx-env"
    assert _hdr(stub.requests[0], "Authorization") == "Bearer " + C["token"]


def test_sandbox_default_node(monkeypatch):
    monkeypatch.setenv(sb.SANDBOX_APP_TOKEN_ENV, "sbat1_x")
    base, _ = sb.SandboxClient()._where()
    assert base == C["auth"]["default_node"]


def test_sandbox_never_follows_a_redirect(stub):
    stub.route("GET", "/api/sdk/sandbox/status", status=302, body=b"", headers={"Location": stub.url + "/elsewhere"})
    with pytest.raises(sb.SandboxError) as ei:
        sb.SandboxClient(node_url=stub.url, app_token=C["token"]).status()
    assert (ei.value.code, ei.value.status) == ("http_302", 302)
    assert stub.paths() == ["/api/sdk/sandbox/status"]


def test_sandbox_token_never_in_repr():
    c = sb.SandboxClient(node_url="http://127.0.0.1:8081", app_token=C["token"])
    assert C["token"] not in repr(c)
    assert C["token"] not in repr(c.box("sbx-1"))


def test_sandbox_public_names():
    for name in ("sandbox", "SandboxClient", "SandboxError", "SandboxBox", "SandboxBoxInfo", "SandboxRunResult", "SandboxRunEvent", "SandboxRunStream", "SandboxFileContent", "SANDBOX_APP_TOKEN_ENV", "SANDBOX_SCOPE"):
        assert name in sb.__all__, name
    # The package root carries only prefixed sandbox names: a generic one
    # would collide with an app's own.
    for name in ("Box", "BoxInfo", "RunResult", "RunEvent", "RunStream", "FileContent", "APP_TOKEN_ENV"):
        assert name not in sb.__all__, name
        assert not hasattr(sb, name), name
    assert not hasattr(sb, "request_app_token")
    assert not hasattr(_sandbox, "request_app_token")
    assert sb.SANDBOX_APP_TOKEN_ENV == C["auth"]["token_env"]
    assert sb.SANDBOX_SCOPE == C["auth"]["scope"]
    assert _sandbox.SANDBOX_LOCAL_PREFIX == C["prefixes"]["local"]


def test_sandbox_box_is_a_context_manager(stub):
    stub.route("POST", "/api/sdk/sandbox/boxes", status=201, body={"box": {"id": "sbx-cm"}})
    stub.route("DELETE", "/api/sdk/sandbox/boxes/sbx-cm", status=200, body={"deleted": True})
    client = sb.SandboxClient(node_url=stub.url, app_token=C["token"])
    with client.create() as box:
        assert box.id == "sbx-cm"
    assert stub.paths("DELETE") == ["/api/sdk/sandbox/boxes/sbx-cm"]
    assert box.stop() is False  # a second stop sends nothing
    assert stub.paths("DELETE") == ["/api/sdk/sandbox/boxes/sbx-cm"]
    # An error inside the block is not hidden by the stop's own error.
    stub.route("POST", "/api/sdk/sandbox/boxes", status=201, body={"box": {"id": "sbx-gone"}})
    stub.route("DELETE", "/api/sdk/sandbox/boxes/sbx-gone", status=404, body={"error": "not_found", "message": "gone"})
    with pytest.raises(RuntimeError):
        with client.create():
            raise RuntimeError("the app's own error")


class _Broken:
    """A response whose stream breaks after one line."""

    def __init__(self, exc):
        self.exc = exc
        self.closed = False

    def __iter__(self):
        yield b'{"type":"stdout","data":"a\\n"}\n'
        raise self.exc

    def close(self):
        self.closed = True


@pytest.mark.parametrize("exc,code", [
    (__import__("http.client").client.IncompleteRead(b"x"), "node_unreachable"),
    (ConnectionResetError(), "node_unreachable"),
    (__import__("socket").timeout(), "timeout"),
])
def test_sandbox_stream_breaks_become_sandbox_errors(exc, code):
    resp = _Broken(exc)
    st = _sandbox.SandboxRunStream(resp, "http://127.0.0.1:8081")
    events = []
    with pytest.raises(sb.SandboxError) as ei:
        for ev in st:
            events.append(ev.type)
    assert ei.value.code == code and ei.value.status == 0
    assert events == ["stdout"]
    assert st.result is not None and st.result.exit_code == -1 and st.result.stdout == "a\n"
    assert resp.closed


def test_sandbox_stream_close_stops_reading(stub):
    lines = [{"type": "stdout", "data": "a"}, {"type": "stdout", "data": "b"}, {"type": "exit", "result": {"exit_code": 0}}]
    stub.route("POST", "/api/sdk/sandbox/boxes/b/exec", status=200, body=("\n".join(json.dumps(x) for x in lines) + "\n").encode())
    with sb.SandboxClient(node_url=stub.url, app_token=C["token"]).box("b").run(["ls"], stream=True) as st:
        for ev in st:
            assert ev.data == "a"
            break
    assert st.result is None
    assert list(st) == []  # closed: nothing more is read


def test_sandbox_no_exit_status_is_minus_one():
    assert _sandbox.parse_run_result({"outcome": "error"}).exit_code == -1
    assert _sandbox.parse_run_result({"exit_code": 0}).exit_code == 0
    assert _sandbox.parse_run_result(None).exit_code == -1


def test_sandbox_own_timeout_is_timeout(stub):
    stub.delay = 1.0
    stub.route("GET", "/api/sdk/sandbox/status", status=200, body={"app_id": "a"})
    with pytest.raises(sb.SandboxError) as ei:
        sb.SandboxClient(node_url=stub.url, app_token=C["token"], timeout=0.1).status()
    assert (ei.value.code, ei.value.status) == ("timeout", 0)


def test_sandbox_timeouts_above_the_node():
    assert _sandbox.CREATE_TIMEOUT == 360.0
    assert _sandbox._run_timeout(None) == 660.0
    assert _sandbox._run_timeout({"wall_ms": 5000}) == 65.0


def test_sandbox_env_is_checked(stub):
    client = sb.SandboxClient(node_url=stub.url, app_token=C["token"])
    for env in ({"": "x"}, {"A=B": "x"}, {"A": 1}):
        with pytest.raises(sb.SandboxError) as ei:
            client.box("b").run(["ls"], env=env)
        assert ei.value.code == "bad_request"
    assert stub.requests == []
