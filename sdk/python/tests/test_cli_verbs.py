"""The read and check verbs of superbased-sdk (v1.49.0 lane sdk). The cases
are sdk/contract/cli-verbs.json, run by the TypeScript SDK too: every case
against a stub, the doctor screen, the flag table and the secrecy guard."""

import calendar
import dataclasses
import io
import json
import os
import tempfile
import time
from urllib.parse import parse_qsl, urlsplit

import pytest

from superbased_sdk import _http
from superbased_sdk._cli import verbs

HERE = os.path.dirname(os.path.abspath(__file__))
CONTRACT_PATH = os.path.join(HERE, "..", "..", "contract", "cli-verbs.json")
if not os.path.exists(CONTRACT_PATH):  # the sdist carries no contract folder
    pytest.skip("sdk/contract/cli-verbs.json is not beside this checkout", allow_module_level=True)
with open(CONTRACT_PATH, encoding="utf-8") as _f:
    CONTRACT = json.load(_f)


class Stub:
    """A key "METHOD /path?query" matches the query too; "METHOD /path" any
    query (when no key names that path with a query). Anything else answers
    status 0, a transport failure, and is recorded as unmatched."""

    def __init__(self, routes):
        self.routes = routes
        self.used = set()
        self.unmatched = []
        self.bodies = {}

    def __call__(self, method, url, body=None, headers=None, timeout=None, **_kw):
        u = urlsplit(url)
        full = f"{method} {u.path}" + (f"?{u.query}" if u.query else "")
        bare = f"{method} {u.path}"
        key = None
        if full in self.routes:
            key = full
        elif bare in self.routes and not any(k.startswith(bare + "?") for k in self.routes):
            key = bare
        if key is None:
            self.unmatched.append(full)
            return _http.Response(status=0, error="no answer")
        self.used.add(key)
        self.bodies[key] = body
        r = self.routes[key]
        return _http.Response(status=r["status"], body=r.get("body"))


def _deps(env, http):
    out, err = io.StringIO(), io.StringIO()
    d = verbs.VerbDeps(env=env, http=http, sleep=lambda _s: None, now=lambda: 1796385600.0, home=tempfile.mkdtemp(prefix="sbo-cli-"), stdout=out, stderr=err)
    return d, out, err


def _subset(got, want, path):
    if isinstance(want, dict):
        assert isinstance(got, dict), f"{path}: want an object, got {got!r}"
        for k, v in want.items():
            _subset(got.get(k), v, f"{path}.{k}")
        return
    assert got == want, path


def _body(raw):
    if isinstance(raw, (bytes, str)):
        return json.loads(raw)
    return raw


@pytest.mark.parametrize("case", CONTRACT["cases"], ids=[c["name"] for c in CONTRACT["cases"]])
def test_contract_case(case):
    s = Stub(case["http"])
    d, out, err = _deps(case["env"], s)
    code = verbs.run_verb(case["argv"], d)
    text = out.getvalue()
    assert code == case["exit"], (text, err.getvalue())
    lines = text.strip().split("\n")
    assert len(lines) == 1, "one JSON document on stdout"
    doc = json.loads(lines[0])
    assert list(doc) == CONTRACT["envelope"]["keys"]
    assert doc["api_version"] == CONTRACT["envelope"]["api_version"]
    assert doc["ok"] is (case["exit"] == 0)
    assert doc["exit"] == case["exit"]
    if case.get("error"):
        assert doc["error"]["code"] == case["error"]
        assert list(doc["error"]) == CONTRACT["envelope"]["error_keys"]
        assert CONTRACT["error_codes"][case["error"]]["exit"] == case["exit"]
    else:
        assert doc["error"] is None
    if case.get("result"):
        _subset(doc["result"], case["result"], "result")
    assert sorted(s.used) == sorted(case["http"]), "every stubbed request is made"
    assert not s.unmatched, s.unmatched
    for k, want in (case.get("request_bodies") or {}).items():
        _subset(_body(s.bodies[k]), want, f"body of {k}")
    for k, v in case["env"].items():
        if k.endswith("_KEY"):
            assert v[v.find(".") + 1:] not in text + err.getvalue(), "the key's secret is never written"
    if case.get("stdout_without_json"):
        d2, out2, _ = _deps(case["env"], Stub(case["http"]))
        verbs.run_verb([a for a in case["argv"] if a != "--json"], d2)
        assert case["stdout_without_json"] in out2.getvalue(), out2.getvalue()


def _details_contain(checks, want):
    """A case's details_contain: each named check's detail holds the text."""
    for id_, text in (want or {}).items():
        c = next((x for x in checks if x["id"] == id_), None)
        assert c is not None and text in c["detail"], f"{id_}: {c and c['detail']!r} lacks {text!r}"


def test_doctor_one_screen_never_a_secret():
    dc = CONTRACT["doctor"]["case"]
    s = Stub(dc["http"])
    d, out, err = _deps(dc["env"], s)
    assert verbs.run_verb(["doctor", "--json"], d) == dc["exit"], err.getvalue()
    doc = json.loads(out.getvalue())
    checks = doc["result"]["checks"]
    assert [c["id"] for c in checks] == CONTRACT["doctor"]["checks"]
    assert {c["id"]: c["status"] for c in checks} == dc["statuses"]
    _details_contain(checks, dc.get("details_contain"))
    ca = [c for c in checks if c["id"] == "customer_api"][0]
    assert ca.get("next") and ca.get("link"), "the customer API check says how to turn it on"
    assert sorted(s.used) == sorted(dc["http"])
    d2, out2, err2 = _deps(dc["env"], Stub(dc["http"]))
    verbs.run_verb(["doctor"], d2)
    everything = out.getvalue() + err.getvalue() + out2.getvalue() + err2.getvalue()
    for secret in dc["never_in_output"]:
        assert secret not in everything


@pytest.mark.parametrize("dc", CONTRACT["doctor"]["more_cases"], ids=[c["name"] for c in CONTRACT["doctor"]["more_cases"]])
def test_doctor_more_cases(dc):
    s = Stub(dc["http"])
    d, out, err = _deps(dc["env"], s)
    assert verbs.run_verb(["doctor", "--json"], d) == dc["exit"], out.getvalue() + err.getvalue()
    checks = json.loads(out.getvalue())["result"]["checks"]
    got = {c["id"]: c["status"] for c in checks}
    _details_contain(checks, dc.get("details_contain"))
    if dc.get("statuses"):
        assert got == dc["statuses"]
    for k, st in (dc.get("statuses_subset") or {}).items():
        assert got[k] == st, k
    assert sorted(s.used) == sorted(dc["http"]), "every stubbed request is made"
    for k, v in dc["env"].items():
        if k.endswith("_KEY"):
            assert v[v.find(".") + 1:] not in out.getvalue() + err.getvalue(), "never the key's secret"


def test_the_verb_and_flag_tables_are_the_contracts():
    assert verbs.VERB_FLAGS == CONTRACT["verbs"]
    assert list(verbs.DOCTOR_CHECKS) == CONTRACT["doctor"]["checks"]
    assert verbs.VERB_ERRORS == {k: v["exit"] for k, v in CONTRACT["error_codes"].items()}
    for verb, spec in CONTRACT["verbs"].items():
        argv = verb.split(" ") + ["x" for _ in spec["args"]]
        for f in spec["flags"]:
            a = [f] if f in ("--json", "--dry-run") else [f, "1"]
            extra = argv[:1] if verb == "admit" and f == "--replay" else argv
            verbs.parse_verb_args(extra + a)  # never raises


def test_traces_tail_prints_each_new_trace_once_and_stops_at_count():
    calls = []

    def http(method, url, **_kw):
        calls.append(url)
        assert urlsplit(url).path == "/v1/sdk/traces"
        traces = [{"trace_id": "b"}, {"trace_id": "a"}] if len(calls) == 1 else [{"trace_id": "c"}, {"trace_id": "b"}, {"trace_id": "a"}]
        return _http.Response(status=200, body={"traces": traces})

    d, out, _ = _deps({"SUPERBASED_API_KEY": "k.secretsecretsecret", "SUPERBASED_ORG_URL": "https://acme.superbased.app"}, http)
    assert verbs.run_verb(["traces", "tail", "--json", "--count", "3", "--interval", "1s"], d) == 0
    docs = [json.loads(line) for line in out.getvalue().strip().split("\n")]
    assert [x["trace"]["trace_id"] for x in docs[:3]] == ["a", "b", "c"]
    assert docs[3]["command"] == "traces tail"
    assert docs[3]["result"]["shown"] == 3


def test_traces_tail_asks_a_duration_back_from_the_servers_clock_and_follows_every_page():
    queries = []

    def http(method, url, **_kw):
        q = dict(parse_qsl(urlsplit(url).query))
        queries.append(q)
        if q.get("cursor") == "p2":
            body = {"traces": [{"trace_id": "b"}, {"trace_id": "a"}]}
        else:
            body = {"traces": [{"trace_id": "d"}, {"trace_id": "c"}], "next_cursor": "p2"}
        return _http.Response(status=200, body=body)

    d, out, _ = _deps({"SUPERBASED_API_KEY": "k.secretsecretsecret", "SUPERBASED_ORG_URL": "https://acme.superbased.app"}, http)
    assert verbs.run_verb(["traces", "tail", "--json", "--count", "4"], d) == 0
    assert queries[0]["since"] == f"{verbs.TAIL_LAG_S}s", "the lag back from the server's own clock"
    assert queries[0]["limit"] == "200"
    assert queries[1]["cursor"] == "p2"
    assert queries[1]["since"] == f"{verbs.TAIL_LAG_S}s"
    docs = [json.loads(line) for line in out.getvalue().strip().split("\n")]
    assert [x["trace"]["trace_id"] for x in docs[:4]] == ["a", "b", "c", "d"]


def test_traces_tail_with_a_client_clock_an_hour_ahead_still_shows_new_traces():
    """Round 4: the window is the server's. The stub reads since on its own
    clock, as the org server does (an RFC 3339 instant as is, a duration back
    from its now); this machine's clock runs an hour ahead."""
    server_start = 1796385600.0  # 2026-12-04T12:00:00Z
    clock = {"client": server_start + 3600, "polls": 0}
    sinces = []
    starts = {"t1": server_start - 120, "t2": server_start + 5, "t3": server_start + 10}

    def http(method, url, **_kw):
        server_now = server_start + clock["polls"] * 7
        clock["polls"] += 1
        if clock["polls"] > 10:  # bounded: a tail that sees nothing ends here, not forever
            return _http.Response(status=503, body={"error": "unavailable", "message": "stop"})
        raw = dict(parse_qsl(urlsplit(url).query))["since"]
        sinces.append(raw)
        if raw.endswith("s") and raw[:-1].isdigit():
            since = server_now - int(raw[:-1])
        else:
            since = calendar.timegm(time.strptime(raw, "%Y-%m-%dT%H:%M:%SZ"))
        listed = [{"trace_id": k} for k, at in sorted(starts.items(), key=lambda kv: -kv[1]) if since <= at <= server_now]
        return _http.Response(status=200, body={"traces": listed})

    def sleep(s):
        clock["client"] += s

    d, out, _ = _deps({"SUPERBASED_API_KEY": "k.secretsecretsecret", "SUPERBASED_ORG_URL": "https://acme.superbased.app"}, http)
    d = dataclasses.replace(d, now=lambda: clock["client"], sleep=sleep)
    assert verbs.run_verb(["traces", "tail", "--json", "--count", "3", "--interval", "7s"], d) == 0
    docs = [json.loads(line) for line in out.getvalue().strip().split("\n")]
    assert [x["trace"]["trace_id"] for x in docs[:3]] == ["t1", "t2", "t3"]
    assert sinces[:3] == ["300s", "307s", "307s"]


def test_traces_tail_forgets_an_id_only_a_whole_poll_after_it_left():
    """a leaves the window at poll 3 and is listed again at poll 4 (a window
    that moved back a rounding second): it is still known, never printed
    twice."""
    answers = [["a"], ["b", "a"], ["b"], ["c", "a"]]

    def http(method, url, **_kw):
        ids = answers.pop(0) if answers else []
        return _http.Response(status=200, body={"traces": [{"trace_id": i} for i in ids]})

    d, out, _ = _deps({"SUPERBASED_API_KEY": "k.secretsecretsecret", "SUPERBASED_ORG_URL": "https://acme.superbased.app"}, http)
    assert verbs.run_verb(["traces", "tail", "--json", "--count", "3", "--interval", "1s"], d) == 0
    docs = [json.loads(line) for line in out.getvalue().strip().split("\n")]
    assert [x["trace"]["trace_id"] for x in docs[:3]] == ["a", "b", "c"]


def test_the_commands_help_lists_the_verbs(capsys):
    from superbased_sdk._setup import cli

    assert cli.main(["--help"]) == 0
    text = capsys.readouterr().out
    for word in ("whoami", "doctor", "traces list", "prompts"):
        assert word in text


def test_the_runtime_never_imports_the_verbs():
    pkg = os.path.join(HERE, "..", "superbased_sdk")
    for name in sorted(os.listdir(pkg)):
        if name.endswith(".py") and name != "__main__.py":
            src = open(os.path.join(pkg, name), encoding="utf-8").read()
            assert "_cli" not in src.replace("_client", ""), name
