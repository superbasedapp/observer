"""The read and check verbs of ``superbased-sdk`` (v1.49.0 lane sdk, tracker
rows CV1-1, CV2-12, CV2-19, CV2-20): ``whoami``, ``doctor``, ``traces
list|show|tail``, ``admit``, ``cost``, ``budget``, ``prompts``. ``setup``
stays the installer (``cli``).

One contract with the TypeScript SDK: ``sdk/contract/cli-verbs.json`` names
the verbs, their flags, the JSON document (``--json``: exactly one document
on stdout) and the error codes, and both test suites run its cases.

Every verb reads the org's hosted SDK API (``/v1/sdk/*``) with the key in
``SUPERBASED_API_KEY`` and the address in ``SUPERBASED_ORG_URL``, else the
SDK key file setup wrote. The key goes only to that address (https, or http
on this computer) and is never printed: every write passes the secret guard
(``out.Secrets``), and only the public key id is shown.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, TextIO, Tuple
from urllib.parse import quote

from .. import _credfile, _destination, _http
from .._setup.out import Secrets

CLI_API_VERSION = 1

#: The verbs and their flags (cli-verbs.json "verbs").
VERB_FLAGS: Dict[str, Dict[str, List[str]]] = {
    "whoami": {"args": [], "flags": ["--json", "--org-url"]},
    "doctor": {"args": [], "flags": ["--json", "--org-url", "--node-url"]},
    "traces list": {"args": [], "flags": ["--json", "--org-url", "--service", "--since", "--until", "--has-model", "--decision", "--q", "--limit", "--cursor"]},
    "traces show": {"args": ["id"], "flags": ["--json", "--org-url"]},
    "traces tail": {"args": [], "flags": ["--json", "--org-url", "--service", "--has-model", "--decision", "--interval", "--count"]},
    "admit": {"args": ["text"], "flags": ["--json", "--org-url", "--replay", "--service", "--dry-run"]},
    "cost": {"args": ["trace_id"], "flags": ["--json", "--org-url"]},
    "budget": {"args": [], "flags": ["--json", "--org-url", "--customer", "--end-user"]},
    "prompts": {"args": [], "flags": ["--json", "--org-url", "--limit", "--after"]},
}

_BOOL_FLAGS = frozenset(("--json", "--dry-run"))

#: The error codes and their exits (cli-verbs.json "error_codes").
VERB_ERRORS: Dict[str, int] = {
    "usage": 4,
    "no_key": 4,
    "no_org_url": 4,
    "bad_org_url": 4,
    "unreachable": 4,
    "rate_limited": 4,
    "unavailable": 4,
    "unauthorized": 3,
    "insufficient_scope": 3,
    "service_mismatch": 3,
    "customer_api_disabled": 4,
    "not_supported": 4,
    "not_found": 1,
    "bad_request": 1,
    "replay_unavailable": 4,
    "denied": 3,
    "ask": 2,
    "checks_failed": 4,
    "unexpected": 1,
}

#: The doctor checks, in order (cli-verbs.json doctor.checks).
DOCTOR_CHECKS = ("destination", "key", "gateway_key", "org", "ingest", "last_export", "last_verdict", "customer_api", "observer")

FIRST_WORDS = ("whoami", "doctor", "traces", "admit", "cost", "budget", "prompts")

VERB_USAGE = """Usage: superbased-sdk <verb> [options]   (uvx superbased-sdk, python -m superbased_sdk)

  setup                     add superbased to this app (setup --help)
  whoami                    the key's id, scopes, services, org and expiry
  doctor                    one screen: destination, key, org, ingest, the
                            last trace and verdict, Observer on this computer
  traces list               --service --since 24h --until --has-model
                            true|false|any (default any: every trace)
                            --decision allow|flag|redact|ask|deny
                            --q <text, a trace id or an sdk- request id>
                            --limit --cursor
  traces show <id>          a trace (or an sdk- request id): spans, admission,
                            scores, cost, its AI gateway calls
  traces tail               new traces as they arrive (--interval 5s, --count N)
  admit "<text>"            ask the org's admission policy (--dry-run records
                            nothing); exit 0 when allowed (an observe-mode
                            deny is allowed), 2 ask, 3 deny; prints the mode
  admit --replay <traceId>  only where the input was stored: the SDK API keeps
                            none, so this says where to replay instead
  cost <traceId>            the trace's cost and where it came from
  budget                    the newest AI gateway call among the newest model
                            traces: reserved, settled, the budget warning,
                            the downgrade skip reason;
                            --customer <id> | --end-user <id>: their caps
  prompts                   the org's prompts ("0 prompts" when none);
                            --limit, --after <name> for the next page

Every verb: --json writes one JSON document on stdout
({api_version, command, ok, exit, result, error}); without it, lines for
people go to stdout and a failure's lines to stderr. --org-url <https url>
names the org (else SUPERBASED_ORG_URL, else the SDK key file). The key is
SUPERBASED_API_KEY, else the SDK key file; it is never printed.

Exit codes: 0 done; 1 not found or a bad request; 2 a person decides (admit:
ask); 3 refused (the key, its scope; admit: deny); 4 environment or usage
(not_supported: the org's server predates the verb's route)."""


def is_verb(argv: Sequence[str]) -> bool:
    """Whether ``argv`` names a verb this module runs."""
    return bool(argv) and argv[0] in FIRST_WORDS


class UsageError(Exception):
    pass


@dataclass
class VerbArgs:
    verb: str
    positional: List[str] = field(default_factory=list)
    flags: Dict[str, str] = field(default_factory=dict)
    json: bool = False


def parse_verb_args(argv: Sequence[str]) -> VerbArgs:
    """Parse ``argv`` into a verb, its positional argument and its flags.
    Raises ``UsageError``."""
    args = list(argv)
    verb = args.pop(0) if args else ""
    if verb == "traces":
        sub = args.pop(0) if args else ""
        if sub not in ("list", "show", "tail"):
            raise UsageError(f"traces takes list, show or tail, not {sub!r}")
        verb = f"traces {sub}"
    spec = VERB_FLAGS.get(verb)
    if spec is None:
        raise UsageError(f"unknown verb {verb!r}")
    out = VerbArgs(verb=verb)
    while args:
        raw = args.pop(0)
        if not raw.startswith("--"):
            out.positional.append(raw)
            continue
        flag, eq, inline = raw.partition("=")
        if flag not in spec["flags"]:
            raise UsageError(f"{verb} takes no {flag}")
        if flag in _BOOL_FLAGS:
            if eq:
                raise UsageError(f"{flag} takes no value")
            out.flags[flag] = "true"
            continue
        if eq:
            value = inline
        else:
            if not args or args[0].startswith("--"):
                raise UsageError(f"{flag} needs a value")
            value = args.pop(0)
        out.flags[flag] = value
    out.json = out.flags.get("--json") == "true"
    replay = verb == "admit" and "--replay" in out.flags
    want = 0 if replay else len(spec["args"])
    if len(out.positional) != want:
        if want:
            raise UsageError(f"{verb} takes " + " ".join(f"<{a}>" for a in spec["args"]))
        raise UsageError(f"{verb} takes no argument {out.positional[0]!r}")
    return out


@dataclass
class VerbError:
    code: str
    message: str
    next: str = ""
    link: str = ""

    def doc(self) -> Dict[str, str]:
        return {"code": self.code, "message": self.message, "next": self.next, "link": self.link}


class _Fail(Exception):
    def __init__(self, err: VerbError, result: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(err.message)
        self.err = err
        self.result = result


def _fail(code: str, message: str, next_: str = "", link: str = "") -> Any:
    raise _Fail(VerbError(code, message, next_, link))


@dataclass
class Target:
    key: str = field(repr=False)
    key_id: str
    org_url: str
    key_source: str
    expires_at: str
    destination: str
    dashboard_url: str
    file: str


def _secure_or_loopback(url: str) -> bool:
    from urllib.parse import urlsplit

    try:
        u = urlsplit(url)
    except ValueError:
        return False
    if not u.hostname:
        return False
    return u.scheme == "https" or (u.scheme == "http" and _http.is_loopback_url(url))


@dataclass
class VerbDeps:
    """The I/O seams (the tests replace them)."""

    env: Mapping[str, str]
    http: Callable[..., _http.Response] = _http.request
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], float] = time.time
    home: Optional[str] = None
    stdout: TextIO = field(default_factory=lambda: sys.stdout)
    stderr: TextIO = field(default_factory=lambda: sys.stderr)


def _held(deps: VerbDeps) -> _credfile.Record:
    path, _problem = _credfile.default_path(deps.env, home=deps.home)
    return _credfile.read(path, env=deps.env) if path else _credfile.Record()


def resolve_target(deps: VerbDeps, org_url_flag: str) -> Target:
    """The key and the org address (the runtime's destination ladder)."""
    rec = _held(deps)
    env_key = (deps.env.get("SUPERBASED_API_KEY") or "").strip()
    key = env_key or (rec.key if rec.state == _credfile.VALID else "")
    if not key:
        msg = f"the SDK key file was refused: {rec.error}" if rec.state == _credfile.REFUSED else "no SDK key: SUPERBASED_API_KEY is not set and there is no SDK key file"
        _fail("no_key", msg, "run `uvx superbased-sdk setup --online`, or set SUPERBASED_API_KEY", "https://superbased.app/docs/sdk/keys-and-scopes")
    org_url = (org_url_flag.strip() or (deps.env.get("SUPERBASED_ORG_URL") or "").strip() or rec.gateway_url or "").rstrip("/")
    if not org_url:
        _fail("no_org_url", "no org address for the key", "set SUPERBASED_ORG_URL or pass --org-url https://<your org>")
    if not _secure_or_loopback(org_url):
        _fail("bad_org_url", f"the org address must be https (http only on this computer): {org_url}")
    key_id = key.split(".", 1)[0] if "." in key[1:] else ""
    return Target(
        key=key,
        key_id=key_id,
        org_url=org_url,
        key_source="env" if env_key else "file",
        expires_at="" if env_key else rec.expires_at,
        destination=(deps.env.get("SUPERBASED_DESTINATION") or "").strip().lower() or rec.destination or "online",
        dashboard_url=rec.dashboard_url,
        file=rec.path,
    )


#: The start of the org's 404 message for a route it does not have (the
#: server's sdkapi.UnknownRouteMessage, the same on every released server).
UNKNOWN_ROUTE = "no SDK control API route "

#: The prefix of an AI gateway key (aigateway.VirtualKeyPrefix): such a key in
#: SUPERBASED_API_KEY is in the wrong variable.
GATEWAY_KEY_PREFIX = "sbo-vk-"

_BY_STATUS = {400: "bad_request", 401: "unauthorized", 403: "insufficient_scope", 404: "not_found", 429: "rate_limited"}


def answer_error(resp: _http.Response) -> VerbError:
    """The verb's error for an HTTP answer that is not a 2xx."""
    b = resp.body if isinstance(resp.body, dict) else {}

    def s(k: str) -> str:
        v = b.get(k)
        return v if isinstance(v, str) else ""

    server = s("error")
    message = s("message") or f"the org answered {resp.status}"
    code = _BY_STATUS.get(resp.status) or ("unavailable" if resp.status >= 500 else "unexpected")
    if server and server in VERB_ERRORS and server != "usage":
        code = server  # the org's own code when it is one of ours
    # A route the org's server does not have: it predates this verb (a v1.48
    # server asked for /v1/sdk/traces), never "no such trace".
    if resp.status == 404 and server == "not_found" and s("message").startswith(UNKNOWN_ROUTE):
        route = s("message")[len(UNKNOWN_ROUTE):] or "the route"
        return VerbError(
            "not_supported",
            f"the org's server does not have this request ({route}): it predates v1.49",
            "ask the org's admin to upgrade the org server to v1.49 or later",
            "https://superbased.app/docs/sdk/cli",
        )
    nxt = s("next")
    if not nxt and code == "insufficient_scope" and s("required_scope"):
        nxt = f"use a key with the {s('required_scope')} scope"
    if not nxt and code == "rate_limited" and resp.headers.get("retry-after"):
        nxt = f"try again in {resp.headers['retry-after']} s"
    return VerbError(code, message, nxt, s("link"))


def _call(deps: VerbDeps, t: Target, method: str, path: str, body: Any = None) -> _http.Response:
    resp = deps.http(method, t.org_url + path, body=body, headers={"Authorization": f"Bearer {t.key}", "X-SBO-SDK-API-Version": "1"}, timeout=10.0)
    if resp.status == 0:
        _fail("unreachable", f"{t.org_url} did not answer ({resp.error or 'no answer'})")
    return resp


def _get_ok(deps: VerbDeps, t: Target, path: str) -> Dict[str, Any]:
    resp = _call(deps, t, "GET", path)
    if not resp.ok:
        e = answer_error(resp)
        raise _Fail(e)
    return resp.body if isinstance(resp.body, dict) else {}


def _enc(v: str) -> str:
    return quote(v, safe="-_.!~*'()")


_TRACE_QUERY = (
    ("service", "--service"),
    ("since", "--since"),
    ("until", "--until"),
    ("has_model", "--has-model"),
    ("decision", "--decision"),
    ("q", "--q"),
    ("limit", "--limit"),
    ("cursor", "--cursor"),
)


def traces_query(flags: Mapping[str, str]) -> str:
    """The query of a traces list, in the contract's fixed order."""
    q = [f"{k}={_enc(flags[f])}" for k, f in _TRACE_QUERY if flags.get(f)]
    return "?" + "&".join(q) if q else ""


def _s(o: Any, k: str) -> str:
    v = o.get(k) if isinstance(o, dict) else None
    return v if isinstance(v, str) else ""


def _objs(v: Any) -> List[Dict[str, Any]]:
    return [x if isinstance(x, dict) else {} for x in v] if isinstance(v, list) else []


def _money(v: Any) -> str:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return "-"
    return "$" + (f"{v:.6f}".rstrip("0").rstrip("."))


@dataclass
class _Done:
    result: Dict[str, Any]
    lines: List[str]
    exit: int = 0
    error: Optional[VerbError] = None


def _whoami(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    b = _get_ok(deps, t, "/v1/sdk/whoami")

    def strs(k: str) -> List[str]:
        v = b.get(k)
        return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []

    # services: None when the org did not report them (a server before
    # v1.49), [] when the key is bound to none (it reads every service).
    services: Optional[List[str]] = strs("services") if isinstance(b.get("services"), list) else None
    result = {
        "key_id": _s(b, "key_id") or t.key_id,
        "org_id": _s(b, "org_id"),
        "workspace_id": _s(b, "workspace_id"),
        "credential_id": _s(b, "credential_id"),
        "scopes": strs("scopes"),
        "services": services,
        "signals": strs("signals"),
        "org_url": t.org_url,
        "destination": t.destination,
        "key_source": t.key_source,
        "expires_at": t.expires_at,
    }
    expires = t.expires_at or ("not known (the key came from SUPERBASED_API_KEY)" if t.key_source == "env" else "not recorded in the SDK key file")
    services_line = "not reported by this server" if services is None else (", ".join(services) or "any (the key is bound to no service)")
    return _Done(
        result,
        [
            f"key {result['key_id']} ({'SUPERBASED_API_KEY' if t.key_source == 'env' else t.file})",
            f"org {result['org_id']}, workspace {result['workspace_id']}, at {t.org_url}",
            "scopes: " + (", ".join(result["scopes"]) or "(none: this key only sends traces)"),
            "services: " + services_line,
            f"destination: {t.destination}",
            f"expires: {expires}",
        ],
    )


def _trace_line(tr: Dict[str, Any]) -> str:
    adm = tr.get("admission") if isinstance(tr.get("admission"), dict) else {}
    parts = [
        _s(tr, "trace_id"),
        _s(tr, "started_at"),
        _s(tr, "service") or "-",
        "model" if tr.get("has_model") is True else "no model",
        f"admission {_s(adm, 'decision')}" if _s(adm, "decision") else "",
    ]
    return "  ".join(p for p in parts if p)


def _traces_list(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    b = _get_ok(deps, t, "/v1/sdk/traces" + traces_query(a.flags))
    traces = _objs(b.get("traces"))
    total = b.get("total")
    hidden = b.get("model_calls_hidden")
    result = {
        "traces": traces,
        "total": total if isinstance(total, int) and not isinstance(total, bool) else len(traces),
        "next_cursor": _s(b, "next_cursor"),
        "model_calls_hidden": hidden if isinstance(hidden, int) and not isinstance(hidden, bool) else 0,
    }
    lines = [_trace_line(tr) for tr in traces] if traces else ["0 traces"]
    if result["model_calls_hidden"]:
        lines.append(hidden_line(result["model_calls_hidden"], a.flags.get("--has-model", "")))
    if result["next_cursor"]:
        lines.append(f"more: --cursor {result['next_cursor']}")
    return _Done(result, lines)


#: The --has-model values that keep the traces WITHOUT a model call (the
#: server's has_model vocabulary); anything else that hides keeps those with one.
_HAS_MODEL_WITHOUT = frozenset(("false", "0", "no", "without"))


def hidden_line(n: int, has_model: str) -> str:
    """The line for the traces ``--has-model`` hid: which side it hid depends
    on the direction asked for."""
    side = "with" if has_model.strip().lower() in _HAS_MODEL_WITHOUT else "without"
    return f"{n} trace{'' if n == 1 else 's'} {side} a model call {'is' if n == 1 else 'are'} hidden (--has-model any shows every trace)"


def _traces_show(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    b = _get_ok(deps, t, f"/v1/sdk/traces/{_enc(a.positional[0])}")
    tr = b.get("trace") if isinstance(b.get("trace"), dict) else {}
    lines = [f"trace {_s(tr, 'trace_id')}  {_s(tr, 'service') or '-'}  {_s(tr, 'started_at')}"]
    for sp in _objs(b.get("spans")):
        lines.append(f"  span {_s(sp, 'name')}" + (f" ({_s(sp, 'model')})" if _s(sp, "model") else ""))
    for v in _objs(b.get("verdicts")):
        lines.append(f"  {_s(v, 'direction') or 'input'} verdict {_s(v, 'decision')}" + (f" ({_s(v, 'criterion_id')})" if _s(v, "criterion_id") else ""))
    for r in _objs(b.get("requests")):
        served = _s(r, "served_model")
        moved = f" -> {served}" if served and served != _s(r, "requested_model") else ""
        lines.append(f"  AI gateway call {_s(r, 'request_id')}: {_s(r, 'requested_model')}{moved}, reserved {_money(r.get('reserved_usd'))}, settled {_money(r.get('settled_usd'))}")
    raw_cost = b.get("cost")
    cost: Dict[str, Any] = raw_cost if isinstance(raw_cost, dict) else {}
    if isinstance(cost.get("total_usd"), (int, float)):
        lines.append(f"  cost {_money(cost.get('total_usd'))}")
    return _Done(b, lines)


def _parse_seconds(raw: str) -> int:
    import re

    m = re.fullmatch(r"(\d+)(s|m)?", raw.strip())
    n = int(m.group(1)) * (60 if m.group(2) == "m" else 1) if m else 0
    if not 1 <= n <= 3600:
        _fail("usage", "--interval takes 1s to 60m")
    return n


#: traces tail's bounds: how far back each poll reaches past the previous one
#: (a trace reaches the org after it started; one later than this is missed by
#: tail, ``traces list`` still shows it), the page size, the most pages one
#: poll follows, and the most ids remembered.
TAIL_LAG_S = 300
_TAIL_PAGE = 200
_TAIL_MAX_PAGES = 10
_TAIL_MAX_SEEN = 10_000


def tail_since(poll_at: float, prev_poll: Optional[float]) -> str:
    """The since of one traces tail poll: a duration the server counts back
    from ITS clock, never an instant from this machine's (round 4: a client
    clock ahead of the server's by more than the lag hid every new trace).
    The first poll reaches TAIL_LAG_S back; each later one the time since the
    previous poll began, measured here (a difference, so this machine's
    offset from the server cancels; rounded down, so a window never starts
    before the previous one), plus TAIL_LAG_S."""
    if prev_poll is None:
        return f"{TAIL_LAG_S}s"
    return f"{int(max(0.0, poll_at - prev_poll)) + TAIL_LAG_S}s"


def _traces_tail(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    interval = _parse_seconds(a.flags.get("--interval", "5s"))
    count: float = float("inf")
    if "--count" in a.flags:
        try:
            count = int(a.flags["--count"])
        except ValueError:
            count = 0
        if count < 1:
            _fail("usage", "--count takes a number from 1")
    # Each id listed, with the last poll that listed it. An id a whole poll
    # (every page followed) no longer lists has left the server's window and
    # cannot come back, since a window never starts before the previous one;
    # it is forgotten one poll later. The server decides, so nothing here
    # compares a trace's start with this machine's clock. Never more than
    # _TAIL_MAX_SEEN (the oldest go first; dicts keep insertion order).
    seen: Dict[str, int] = {}
    prev_poll: Optional[float] = None
    poll = 0
    shown = 0
    while True:
        poll_at = deps.now()
        poll += 1
        flags = {k: v for k, v in a.flags.items() if k not in ("--interval", "--count")}
        flags.update({"--since": tail_since(poll_at, prev_poll), "--limit": str(_TAIL_PAGE)})
        prev_poll = poll_at
        # Every page of the window (newest first), then oldest first: a burst
        # of more than one page is shown whole, not cut at the newest page.
        batch: List[Dict[str, Any]] = []
        whole = False
        for _page in range(_TAIL_MAX_PAGES):
            b = _get_ok(deps, t, "/v1/sdk/traces" + traces_query(flags))
            batch.extend(_objs(b.get("traces")))
            nxt = _s(b, "next_cursor")
            if not nxt:
                whole = True
                break
            flags["--cursor"] = nxt
        for tr in reversed(batch):
            tid = _s(tr, "trace_id")
            if not tid:
                continue
            new = tid not in seen
            seen[tid] = poll
            if not new:
                continue
            if a.json:
                out.raw(json.dumps({"api_version": CLI_API_VERSION, "command": "traces tail", "trace": tr}, separators=(",", ":"), ensure_ascii=False))
            else:
                out.say(_trace_line(tr))
            shown += 1
            if shown >= count:
                return _Done({"shown": shown}, [])
        if whole:
            for tid in [k for k, at in seen.items() if at < poll - 1]:
                del seen[tid]
        while len(seen) > _TAIL_MAX_SEEN:
            del seen[next(iter(seen))]
        deps.sleep(interval)


#: admit's exit, keyed on whether the org ALLOWED the text (an observe-mode
#: deny is allowed: recorded, not enforced), then the decision: walked top
#: down, the first row that matches decides. (allowed, decision or None, exit, code)
_ADMIT_EXIT: Tuple[Tuple[bool, Optional[str], int, str], ...] = (
    (True, None, 0, ""),
    (False, "ask", 2, "ask"),
    (False, None, 3, "denied"),
)


def admit_exit(allowed: bool, decision: str) -> Tuple[int, str]:
    """The exit row for an admit answer."""
    for row_allowed, row_decision, code_exit, code in _ADMIT_EXIT:
        if row_allowed == allowed and (row_decision is None or row_decision == decision):
            return code_exit, code
    return 1, "unexpected"


def _admit(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    if "--replay" in a.flags:
        dash = t.dashboard_url.rstrip("/")
        _fail(
            "replay_unavailable",
            f"trace {a.flags['--replay']}: the SDK API stores no input (it is content-free), so the CLI cannot replay it",
            'run admit "<the text>" with the input from your app, or replay stored traces on the dashboard '
            f"(AI apps > Admission replay{'' if dash else ', /trajectories/admission-replay'}; needs an admin)",
            f"{dash}/trajectories/admission-replay" if dash else "",
        )
    body: Dict[str, Any] = {"text": a.positional[0], "dry_run": a.flags.get("--dry-run") == "true"}
    if a.flags.get("--service"):
        body["service"] = a.flags["--service"]
    resp = _call(deps, t, "POST", "/v1/sdk/admit", body)
    if not resp.ok:
        raise _Fail(answer_error(resp))
    b = resp.body if isinstance(resp.body, dict) else {}
    decision = _s(b, "decision")
    result = {
        "decision": decision,
        "allowed": b.get("allowed") is True,
        "mode": _s(b, "mode"),
        "criterion": _s(b, "criterion"),
        "reason": _s(b, "reason"),
        "verdict_id": _s(b, "verdict_id"),
        "dry_run": body["dry_run"],
    }
    lines = [
        (decision or "no decision") + (f" ({result['criterion']})" if result["criterion"] else "") + (f": {result['reason']}" if result["reason"] else ""),
        f"mode: {result['mode'] or 'not reported'}; {'allowed' if result['allowed'] else 'refused'}",
    ]
    if result["allowed"] and decision in ("deny", "ask"):
        would = "would deny" if decision == "deny" else "would ask about"
        mode = f"in {result['mode']} mode " if result["mode"] else ""
        lines.append(f"  not enforced: the policy {would} this text, and {mode}the app's call goes ahead")
    exit_code, code = admit_exit(bool(result["allowed"]), decision)
    if code:
        return _Done(result, lines, exit_code, VerbError(code, "; ".join(lines)))
    return _Done(result, lines)


def _cost(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    b = _get_ok(deps, t, f"/v1/sdk/traces/{_enc(a.positional[0])}/cost")
    src = _s(b, "source")
    return _Done(b, [f"trace {a.positional[0]}: {_money(b.get('total_usd'))}" + (f" ({src})" if src else "")])


#: How many of the newest model traces budget looks through for a call.
BUDGET_TRACES = 5


def no_call_line(model_traces: int) -> str:
    """budget's words when it found no AI gateway call: it read only the
    newest model traces of 7 days, and a call made without a trace is in none."""
    if model_traces == 0:
        return "no model call with a trace in the last 7 days, so no AI gateway call to show (a call sent without a trace is not listed)"
    return f"none of the {model_traces} newest model trace{'' if model_traces == 1 else 's'} went through the AI gateway (a call sent without a trace is not listed)"


def _budget(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    if "--customer" in a.flags and "--end-user" in a.flags:
        _fail("usage", "name one of --customer and --end-user")
    # The newest call: the newest model traces in turn, until one went
    # through the AI gateway (a model trace whose call went straight to the
    # provider has no gateway call to show).
    lst = _get_ok(deps, t, f"/v1/sdk/traces?has_model=true&limit={BUDGET_TRACES}")
    traces = _objs(lst.get("traces"))
    last: Optional[Dict[str, Any]] = None
    lines: List[str] = []
    for tr in traces:
        try:
            r: Optional[Dict[str, Any]] = _get_ok(deps, t, f"/v1/sdk/requests/{_enc(_s(tr, 'trace_id'))}")
        except _Fail as exc:
            if exc.err.code != "not_found":
                raise
            r = None
        if r is not None:
            last = {
                "request_id": _s(r, "request_id"),
                "trace_id": _s(r, "trace_id"),
                "reserved_usd": r.get("reserved_usd", 0),
                "settled_usd": r.get("settled_usd", 0),
                "settled": r.get("settled") is True,
                "budget_warning": _s(r, "budget_warning"),
                "skip_reason": _s(r, "downgrade_skipped"),
            }
            lines.append(
                f"last AI gateway call {last['request_id']}: reserved {_money(last['reserved_usd'])}, settled {_money(last['settled_usd'])}"
                + ("" if last["settled"] else " (not settled yet)")
            )
            if last["budget_warning"]:
                lines.append(f"  over a soft cap: {last['budget_warning']}")
            lines.append(f"  last skip reason: {last['skip_reason'] or 'none'}")
            break
    if last is None:
        lines.append(no_call_line(len(traces)))
    windows: List[Dict[str, Any]] = []
    subject = ""
    if "--customer" in a.flags:
        subject = f"customer={_enc(a.flags['--customer'])}"
    elif "--end-user" in a.flags:
        subject = f"end_user={_enc(a.flags['--end-user'])}"
    if subject:
        q = _get_ok(deps, t, f"/v1/sdk/quota?{subject}")
        windows = _objs(q.get("windows"))
        if not windows:
            lines.append("no cap for this subject")
        for w in windows:
            for lim in _objs(w.get("limits")):
                lines.append(f"{_s(w, 'window')} cap {lim.get('cap')} {_s(lim, 'unit')}: committed {lim.get('committed')}, remaining {lim.get('remaining')}")
    else:
        lines.append("caps: name --customer <id> or --end-user <id>")
    return _Done({"last_call": last, "windows": windows}, lines)


def _prompts(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    t = resolve_target(deps, a.flags.get("--org-url", ""))
    q = [f"{k}={_enc(a.flags[f])}" for k, f in (("limit", "--limit"), ("after", "--after")) if a.flags.get(f)]
    path = "/v1/sdk/prompts" + ("?" + "&".join(q) if q else "")
    b = _get_ok(deps, t, path)
    lst = _objs(b.get("prompts"))
    lines = [f"{len(lst)} prompt{'' if len(lst) == 1 else 's'}"] + [f"  {_s(p, 'name')}  v{p.get('latest_version', '?')}  {_s(p, 'type')}" for p in lst]
    if _s(b, "next_after"):
        lines.append(f"more: --after {_s(b, 'next_after')}")
    return _Done({"count": len(lst), "prompts": lst, "next_after": _s(b, "next_after")}, lines)


#: A refused probe's status by its error code: a scope the key lacks is not a
#: fault, an API the admin left off is a warning.
#: A server before v1.49 has no trace API: nothing to check, not a fault.
_PROBE_STATUS = {"insufficient_scope": "skip", "customer_api_disabled": "warn", "not_supported": "skip"}


def _check(id_: str, status: str, detail: str, next_: str = "", link: str = "") -> Dict[str, str]:
    c = {"id": id_, "status": status, "detail": detail}
    if next_:
        c["next"] = next_
    if link:
        c["link"] = link
    return c


def ingest_check(who: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """doctor's ingest check, from the whoami answer (None: whoami failed)."""
    if who is None:
        return _check("ingest", "skip", "the org did not answer whoami (see org)")
    app = who.get("app") if isinstance(who.get("app"), dict) else {}
    can = app.get("can_send_traces")
    if not isinstance(can, bool):
        return _check("ingest", "skip", "whether this key may send traces is not reported by this server (it predates v1.49); the last_export check shows what arrived")
    if not can:
        signals = ", ".join(x for x in who.get("signals") or [] if isinstance(x, str))
        return _check("ingest", "fail", f"this key may not send traces (its signals: {signals or 'none'})", "make a key that may send traces: `uvx superbased-sdk setup --online --replace`")
    return _check("ingest", "ok", "this key may send traces (whoami: can_send_traces); last_export shows what arrived")


def _doctor(a: VerbArgs, deps: VerbDeps, out: "_Out") -> _Done:
    checks: List[Dict[str, str]] = []
    t: Optional[Target] = None
    try:
        t = resolve_target(deps, a.flags.get("--org-url", ""))
    except _Fail as exc:
        e = exc.err
        no_key = e.code == "no_key"
        checks.append(_check("destination", "skip" if no_key else "fail", e.message, e.next))
        checks.append(_check("key", "fail", e.message, e.next, e.link) if no_key else _check("key", "ok", "a key is present"))
    if t is not None:
        checks.append(_check("destination", "ok", f"{t.destination}: {t.org_url}"))
        exp = _parse_time(t.expires_at)
        now = deps.now()
        if t.key.startswith(GATEWAY_KEY_PREFIX):
            checks.append(
                _check(
                    "key",
                    "fail",
                    "SUPERBASED_API_KEY holds an AI gateway key (sbo-vk-...): it calls models, it cannot send traces or read the SDK API",
                    "put it in SUPERBASED_AI_GATEWAY_KEY, and an SDK key in SUPERBASED_API_KEY (`uvx superbased-sdk setup --online`)",
                )
            )
        elif exp is not None and exp <= now:
            checks.append(_check("key", "fail", f"key {t.key_id} expired {t.expires_at}", "run `uvx superbased-sdk setup --online --replace`"))
        elif exp is not None and exp - now < 14 * 86400:
            checks.append(_check("key", "warn", f"key {t.key_id} expires {t.expires_at}", "run `uvx superbased-sdk setup --online --replace` before then"))
        else:
            src = "SUPERBASED_API_KEY" if t.key_source == "env" else t.file
            checks.append(_check("key", "ok", f"key {t.key_id} from {src}" + (f", expires {t.expires_at}" if t.expires_at else "")))
    if (deps.env.get("SUPERBASED_AI_GATEWAY_KEY") or "").strip():
        checks.append(_check("gateway_key", "ok", "an AI gateway key is present (SUPERBASED_AI_GATEWAY_KEY)"))
    else:
        checks.append(_check("gateway_key", "skip", "no AI gateway key (only needed to send model calls through the AI gateway)"))

    refused = False
    if t is not None:
        target = t

        def probe(id_: str, fn: Callable[[], Dict[str, str]]) -> None:
            nonlocal refused
            try:
                checks.append(fn())
            except _Fail as exc:
                e = exc.err
                checks.append(_check(id_, _PROBE_STATUS.get(e.code, "fail"), e.message, e.next, e.link))
                if e.code == "unauthorized":
                    refused = True

        who: Dict[str, Any] = {}

        def org() -> Dict[str, str]:
            b = _get_ok(deps, target, "/v1/sdk/whoami")
            who["answer"] = b
            scopes = [x for x in b.get("scopes") or [] if isinstance(x, str)]
            return _check("org", "ok", f"org {_s(b, 'org_id')} knows key {_s(b, 'key_id') or target.key_id}; scopes {', '.join(scopes) or '(none)'}")

        def last_export() -> Dict[str, str]:
            b = _get_ok(deps, target, "/v1/sdk/traces?since=7d&limit=50")
            traces = _objs(b.get("traces"))
            if traces:
                first = traces[0]
                checks.append(_check("last_export", "ok", f"the org's newest trace: {_s(first, 'trace_id')} at {_s(first, 'started_at')} ({_s(first, 'service') or 'no service'})"))
            else:
                checks.append(_check("last_export", "warn", "the org received no trace from this workspace in 7 days", "run the app once; `superbased-sdk traces tail` shows traces as they arrive"))
            for tr in traces:
                adm = tr.get("admission") if isinstance(tr.get("admission"), dict) else {}
                if _s(adm, "decision"):
                    crit = f" ({_s(adm, 'criterion_id')})" if _s(adm, "criterion_id") else ""
                    return _check("last_verdict", "ok", f"{_s(adm, 'decision')}{crit} on trace {_s(tr, 'trace_id')}")
            return _check("last_verdict", "skip", "no admission verdict among the newest traces")

        def customer_api() -> Dict[str, str]:
            _get_ok(deps, target, "/v1/sdk/quota?customer=superbased-doctor")
            return _check("customer_api", "ok", "the customer governance API (get_quota, get_usage_ledger) is on")

        probe("org", org)
        # Whether this key may send traces, from whoami: the doctor
        # sends no export of its own (an empty one would count on the org's
        # ingest meters as a real request).
        checks.append(ingest_check(who.get("answer")))
        before = len(checks)
        probe("last_export", last_export)
        if len(checks) == before + 1:
            # The read was refused: one row came back for both checks.
            checks.append(dict(checks[-1], id="last_verdict"))
        probe("customer_api", customer_api)
    else:
        for id_ in ("org", "ingest", "last_export", "last_verdict", "customer_api"):
            checks.append(_check(id_, "skip", "no key"))

    node_url = (a.flags.get("--node-url") or deps.env.get("SUPERBASED_NODE_URL") or _destination.DEFAULT_NODE_URL).rstrip("/")
    resp = deps.http("GET", node_url + "/api/sdk/destination", timeout=0.5)
    b = resp.body if isinstance(resp.body, dict) else {}
    if resp.status == 200 and b.get("api_version") == 1:
        raw_local = b.get("local")
        local: Dict[str, Any] = raw_local if isinstance(raw_local, dict) else {}
        node = _check("observer", "ok", f"Observer answers at {node_url}; AI Apps {'off' if local.get('enabled') is False else 'on'}" + ("; signed in" if b.get("signed_in") is True else ""))
    elif resp.status == 0:
        node = _check("observer", "skip", f"Observer is not answering at {node_url}")
    else:
        node = _check("observer", "skip", f"{node_url} is not Observer")
    if node["status"] == "skip" and t is not None and t.destination != "online":
        node = dict(node, status="fail", next="start it with `observer start`")
    checks.append(node)

    failed = any(c["status"] == "fail" for c in checks)
    lines = []
    for c in checks:
        line = f"{c['status'].upper():<4}  {c['id']:<12}  {c['detail']}"
        if c.get("next"):
            line += f"\n      next: {c['next']}"
        if c.get("link"):
            line += f"\n      {c['link']}"
        lines.append(line)
    if not failed:
        return _Done({"checks": checks}, lines)
    code = "unauthorized" if refused else "checks_failed"
    return _Done({"checks": checks}, lines, 3 if refused else 4, VerbError(code, "a check failed"))


def _parse_time(raw: str) -> Optional[float]:
    if not raw:
        return None
    from datetime import datetime

    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


_RUNNERS: Dict[str, Callable[[VerbArgs, VerbDeps, "_Out"], _Done]] = {
    "whoami": _whoami,
    "doctor": _doctor,
    "traces list": _traces_list,
    "traces show": _traces_show,
    "traces tail": _traces_tail,
    "admit": _admit,
    "cost": _cost,
    "budget": _budget,
    "prompts": _prompts,
}


class _Out:
    """The verbs' writer: every byte through the secret guard."""

    def __init__(self, secrets: Secrets, stdout: TextIO, stderr: TextIO) -> None:
        self.secrets = secrets
        self.stdout = stdout
        self.stderr = stderr

    def _w(self, stream: TextIO, text: str) -> None:
        try:
            stream.write(self.secrets.scrub(text) + "\n")
            stream.flush()
        except Exception:  # noqa: BLE001 - a closed pipe never breaks the verb
            pass

    def say(self, text: str) -> None:
        self._w(self.stdout, text)

    def warn(self, text: str) -> None:
        self._w(self.stderr, text)

    def raw(self, text: str) -> None:
        self._w(self.stdout, text)


def _envelope(command: str, exit_code: int, result: Optional[Dict[str, Any]], error: Optional[VerbError]) -> str:
    doc = {"api_version": CLI_API_VERSION, "command": command, "ok": exit_code == 0, "exit": exit_code, "result": result, "error": error.doc() if error else None}
    return json.dumps(doc, separators=(",", ":"), ensure_ascii=False, default=str)


def run_verb(argv: Sequence[str], deps: Optional[VerbDeps] = None) -> int:
    """Run a verb; the exit code. Never raises."""
    deps = deps or VerbDeps(env=dict(os.environ))
    json_mode = "--json" in argv
    secrets = Secrets()
    secrets.add((deps.env.get("SUPERBASED_API_KEY") or "").strip(), (deps.env.get("SUPERBASED_AI_GATEWAY_KEY") or "").strip())
    out = _Out(secrets, deps.stdout, deps.stderr)
    try:
        a = parse_verb_args(argv)
    except UsageError as exc:
        command = f"traces {argv[1]}" if len(argv) > 1 and argv[0] == "traces" else (argv[0] if argv else "")
        if json_mode:
            out.raw(_envelope(command, VERB_ERRORS["usage"], None, VerbError("usage", str(exc), "superbased-sdk --help")))
        out.warn(f"superbased-sdk: {exc}")
        if not json_mode:
            out.warn(VERB_USAGE)
        return VERB_ERRORS["usage"]
    try:
        rec = _held(deps)
        if rec.key:
            secrets.add(rec.key)
    except Exception:  # noqa: BLE001 - resolve_target reports it
        pass
    try:
        done = _RUNNERS[a.verb](a, deps, out)
    except _Fail as exc:
        exit_code = VERB_ERRORS.get(exc.err.code, 1)
        if json_mode:
            out.raw(_envelope(a.verb, exit_code, exc.result, exc.err))
        else:
            out.warn(f"{a.verb}: {exc.err.message}")
            if exc.err.next:
                out.warn(f"  next: {exc.err.next}")
            if exc.err.link:
                out.warn(f"  {exc.err.link}")
        return exit_code
    except Exception as exc:  # noqa: BLE001 - a bug: exit 1, the message only
        err = VerbError("unexpected", f"{type(exc).__name__}: {exc}")
        if json_mode:
            out.raw(_envelope(a.verb, 1, None, err))
        else:
            out.warn(f"{a.verb}: {err.message}")
        return 1
    if json_mode:
        out.raw(_envelope(a.verb, done.exit, done.result, done.error if a.verb != "traces tail" else None))
    else:
        for line in done.lines:
            out.say(line)
    return done.exit
