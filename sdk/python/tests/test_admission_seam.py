"""The AI Apps seam fixtures (sdk/contract/verdict-cases.json,
admission-route-cases.json, policy-verify-cases.json,
fixtures/setup/sdk-credential-file-seam.json) and the route behaviour of
admit() (contract docs/plans/ai-apps-seam-build-contract-2026-12-02.md)."""

import json
import logging
import os
import pathlib
import time

import pytest

import superbased_sdk
from superbased_sdk import _admit, _credfile, _seam

CONTRACT = pathlib.Path(__file__).resolve().parents[2] / "contract"


def load(name):
    return json.loads((CONTRACT / name).read_text(encoding="utf-8"))


VERDICTS = load("verdict-cases.json")
ROUTES = load("admission-route-cases.json")
VERIFY = load("policy-verify-cases.json")


def test_advertised_matches_fixture():
    assert sorted(_seam.ADVERTISED) == sorted(VERDICTS["sdk_capabilities"])
    caps = load("admission-sdk-capabilities.json")
    rows = tuple((r["token"], r["when"], tuple(r.get("fields") or r.get("types") or ())) for r in caps["rows"])
    assert rows == _seam.CAP_ROWS
    assert sorted(_seam.KNOWN_CRITERION_TYPES) == caps["known_criterion_types"]


@pytest.mark.parametrize("case", VERDICTS["cases"], ids=[c["id"] for c in VERDICTS["cases"]])
def test_verdict_cases(case):
    exp = case["expect"]
    p = _seam.plan_for(json.dumps(case["policy"]))
    outcome = {"local": "decided"}.get(p["outcome"], p["outcome"])
    assert outcome == exp["outcome"]
    assert p["missing_capabilities"] == exp["missing_capabilities"]
    if exp["outcome"] == "refuse_policy":
        assert p["reject_code"] == exp["reject_code"]
        return
    if exp["outcome"] != "decided":
        return
    t = [0.0]
    bucket = _seam.RateBucket(clock=lambda: t[0])
    req = case["request"]
    per = (p["body"].get("rate") or {}).get("per_instance")
    for _ in range(req["prior_requests"]):
        bucket.take(per["requests"], per["window_seconds"])
    got = _seam.evaluate(p["body"], req, bucket)
    for k in ("allowed", "decision", "severity", "criterion", "reason", "degraded", "mode"):
        assert got[k] == exp[k], k
    assert got["retry_after_ms"] == exp.get("retry_after_ms", 0)


def test_allow_model_no_model_has_its_own_reason():
    # E2E-13: naming no model is refused with its own reason (pass the model
    # to admit()), distinct from a model the list does not allow.
    p = _seam.plan_for(json.dumps({"mode": "enforce", "allow": {"models": ["gpt-5-nano"]}}))
    bucket = _seam.RateBucket(clock=lambda: 0.0)
    none = _seam.evaluate(p["body"], {"text": "hi", "model": " ", "models": [""]}, bucket)
    off = _seam.evaluate(p["body"], {"text": "hi", "model": "gpt-5"}, bucket)
    on = _seam.evaluate(p["body"], {"text": "hi", "model": "gpt-5-nano"}, bucket)
    assert none["criterion"] == off["criterion"] == "allow.model"
    assert not none["allowed"] and not off["allowed"]
    # The end user's reason names no developer step (the dashboard does).
    assert "named no model" in none["reason"] and "admit()" not in none["reason"]
    assert off["reason"] == "This model is not allowed for this app."
    assert on["allowed"]


@pytest.mark.parametrize("case", ROUTES["cases"], ids=[c["id"] for c in ROUTES["cases"]])
def test_route_cases(case):
    a = case["admission_route"]
    args = (a["argument"], a["env"], a["sdk_file"], case["destination"], case["destination_source"])
    if case["expect"].get("error"):
        with pytest.raises(_seam.RouteError) as ei:
            _seam.resolve_route(*args)
        # D8: why, the next step and where.
        assert "superbased-sdk setup" in str(ei.value) and _seam.DOCS_ROUTE in str(ei.value)
        return
    assert _seam.resolve_route(*args) == (case["expect"]["route"], case["expect"]["route_source"])


def test_announce_lines():
    a = ROUTES["announce"]
    for ex in a["examples"]:
        assert _seam.announce_line(ex["route"], ex["route_source"], ex["version"]) == ex["line"]
    st = a["stale_example"]
    assert _seam.stale_line(st["applied"], st["published"]) == st["line"]
    assert ROUTES["route_none_verdict"]["reason"] == _seam.ROUTE_NONE_REASON
    assert ROUTES["span_attributes"] == [_seam.ATTR_ROUTE, _seam.ATTR_ROUTE_SOURCE, _seam.ATTR_POLICY_VERSION]


def _verify(case):
    return _seam.verify_policy(
        json.loads(json.dumps(case["response"])), case["pin"], case["org_id"], case["service"], case["environment_id"], case["last_accepted"]
    )


def _assert_verified(case, got):
    exp = case["expect"]
    assert got["status"] == exp["status"]
    assert got["reject_code"] == exp.get("reject_code", "")
    assert got["missing_capabilities"] == exp["missing_capabilities"]
    assert got["version"] == exp["version"]
    assert got["digest"] == exp.get("digest", "")
    assert got["judged"] == exp["judged"]
    if got["reject_code"]:
        assert got["reject_code"] in VERIFY["reject_codes"]
    if got["status"] == "accepted":
        assert got["service"] == case["response"]["service"]


@pytest.mark.parametrize("case", VERIFY["cases"], ids=[c["id"] for c in VERIFY["cases"]])
def test_policy_verify_cases(case):
    _assert_verified(case, _verify(case))


def _b64(s):
    import base64

    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


EDGES = [c for c in VERIFY["cases"] if c["id"].startswith("ed25519-")]


def _edge_verdicts():
    out = {}
    for case in EDGES:
        r = case["response"]["resource"]
        msg = _seam.signing_message(r, r["binding"])
        out[case["id"]] = _seam.ed25519_verify(_b64(r["public_key"]), msg, _b64(r["signature"]))
    return out


def test_ed25519_edge_cases_match_go():
    # Each ed25519-* vector, straight through ed25519_verify: Go's outcome.
    assert len(EDGES) >= 8
    for cid, got in _edge_verdicts().items():
        case = next(c for c in EDGES if c["id"] == cid)
        assert got is (case["expect"]["status"] == "accepted"), cid


@pytest.mark.parametrize("verdict", [True, False])
def test_ed25519_verify_ignores_the_cryptography_package(verdict, monkeypatch):
    # L-458 (Opus review, branch fix/1480-gate-findings): the verdict never
    # depends on the optional cryptography package or the OpenSSL it links.
    # A stand-in Ed25519 that accepts (or refuses) everything is put where an
    # import would find it; ed25519_verify's verdicts stay Go's.
    import sys
    import types

    want = _edge_verdicts()

    class Key:
        @staticmethod
        def from_public_bytes(_pub):
            return Key()

        def verify(self, _sig, _msg):
            if not verdict:
                raise ValueError("refused by the stand-in")

    fake = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ed25519")
    fake.Ed25519PublicKey = Key
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.ed25519", fake)
    assert _edge_verdicts() == want


def test_ed25519_verify_matches_go_where_cryptography_is_installed():
    # With the real cryptography package imported, ed25519_verify's verdicts
    # are still the vectors' (Go's), and _seam holds no reference to it.
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    for case in EDGES:
        assert _edge_verdicts()[case["id"]] is (case["expect"]["status"] == "accepted"), case["id"]
    assert not [n for n in vars(_seam) if "cryptography" in n.lower()]


def test_no_pin_is_no_pin():
    # With no pin, org or bound service held, nothing is verified (L1a, P3).
    case = VERIFY["cases"][0]
    for pin, org, svc in (("", case["org_id"], "checkout"), (case["pin"], "", "checkout"), (case["pin"], case["org_id"], ""), (case["pin"], case["org_id"], "  ")):
        assert _seam.verify_policy(case["response"], pin, org, svc)["status"] == "no_pin"


ADMIT_PROBES = [(c, p) for c in VERIFY["cases"] for p in c.get("admit", [])]


@pytest.mark.parametrize("case,probe", ADMIT_PROBES, ids=[f'{c["id"]}-{p["app_service"]}-{len(p["text"])}' for c, p in ADMIT_PROBES])
def test_admit_probe_uses_bound_service(case, probe, no_route, monkeypatch):
    # Finding M1: through the real admit() path, applies_to.services is
    # matched against the verified bound service, whatever the app's own
    # service.name (app_service) is.
    assert len(ADMIT_PROBES) >= 4
    monkeypatch.setattr(_admit, "_service_name", lambda env: probe["app_service"])

    def fake_fetch(method, url, headers, body):
        if url.endswith("/v1/sdk/lease"):
            return 200, {}, json.dumps({"leases": [], "strict_caps": [], "refused": []}).encode()
        if url.endswith("/v1/sdk/policy/state"):
            return 204, {}, b""
        return 200, {}, json.dumps(case["response"]).encode()

    monkeypatch.setattr(_admit, "_fetch", fake_fetch)
    monkeypatch.setattr(_admit, "_post", lambda *a, **k: pytest.fail("org check called"))
    _admit.configure_route(_plan(policy_key_pin=case["pin"], org_id=case["org_id"], bound_service=case["service"]), {}, "in-sdk")
    v = superbased_sdk.admit(probe["text"])
    exp = probe["expect"]
    for k in ("allowed", "decision", "severity", "criterion", "reason", "degraded", "mode"):
        assert getattr(v, k) == exp[k], k


def test_bound_service_from_env_wins_as_a_pair(no_route):
    case = _signed_response("accepted")
    plan = _plan(policy_key_pin=case["pin"], org_id=case["org_id"], bound_service="billing", bound_environment_id="file-env")
    st = _admit.configure_route(plan, {_seam.ENV_BOUND_SERVICE: "Checkout", _seam.ENV_BOUND_ENVIRONMENT_ID: "env-a"}, "in-sdk")
    assert (st.policy.service, st.policy.environment_id, bool(st.policy.pin)) == ("Checkout", "env-a", True)
    st = _admit.configure_route(plan, {}, "in-sdk")
    assert (st.policy.service, st.policy.environment_id) == ("billing", "file-env")


def test_no_bound_service_refuses_the_pull_with_next_step(no_route, caplog):
    case = _signed_response("accepted")
    with caplog.at_level(logging.WARNING, logger="superbased_sdk"):
        st = _admit.configure_route(_plan(policy_key_pin=case["pin"], org_id=case["org_id"]), {}, "in-sdk")
    assert _seam.NO_SERVICE_WARNING in caplog.text and st.policy.pin == ""


def test_policy_floor_survives_restart(tmp_path):
    # Finding L1c: the accepted version is kept next to the credential file,
    # so a restarted client refuses an older signed version; a corrupt file
    # is no floor, and a write never lowers one.
    newer, older = _signed_response("judged-accepted"), _signed_response("accepted")
    path = _seam.policy_floor_path(str(tmp_path / "sub" / "sdk-credential"))

    def client(case):
        return _seam.PolicyClient(
            "https://gw.example", "k1.s", case["pin"], case["org_id"],
            lambda m, u, h, b: (200, {}, json.dumps(case["response"]).encode()),
            service=case["service"], environment_id=case["environment_id"], floor_path=path,
        )

    first = client(newer)
    assert first.refresh() == "accepted" and first.version == 9
    if os.name != "nt":
        assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    restarted = client(older)
    assert restarted.refresh() == "verify_failed" and restarted.reject_code == "version_replay" and restarted.version == 0
    key = _seam.policy_floor_key(older["org_id"], _seam.sdk_app_subject(older["service"], older["environment_id"]))
    _seam.write_policy_floor(path, key, 7, older["expect"]["digest"])
    assert _seam.read_policy_floor(path, key)["version"] == 9
    with open(path, "w") as fh:
        fh.write("{not json")
    fresh = client(older)
    assert fresh.refresh() == "accepted" and fresh.version == 7
    assert _seam.read_policy_floor(path, key)["version"] == 7
    assert _seam.read_policy_floor(path, _seam.policy_floor_key(older["org_id"], _seam.sdk_app_subject("billing", ""))) is None


def test_credential_file_seam_lines(tmp_path):
    fx = load("fixtures/setup/sdk-credential-file-seam.json")
    key, fields, err = _credfile.parse(("\n".join(fx["lines"]) + "\n").encode())
    assert not err
    rec = _credfile.record_from(str(tmp_path / "f"), key, fields)
    for k, v in fx["expect"].items():
        assert getattr(rec, k) == v
    exp = fx["expect"]
    assert _credfile.seam_lines(exp["admission_route"], exp["policy_key_pin"], exp["org_id"], exp["service"], exp["environment_id"]) == fx["seam_lines"]
    import base64
    import hashlib

    pk = fx["org_policy_public_key"]
    assert hashlib.sha256(base64.urlsafe_b64decode(pk + "=" * (-len(pk) % 4))).hexdigest() == exp["policy_key_pin"]


@pytest.fixture()
def no_route(monkeypatch):
    for k in ("SUPERBASED_ADMISSION_ROUTE", "SUPERBASED_ADMISSION_ENDPOINT", "SUPERBASED_ORG_URL"):
        monkeypatch.delenv(k, raising=False)
    _admit.reset_route_for_tests()
    yield
    _admit.reset_route_for_tests()


def test_admit_route_none_makes_no_call(no_route, monkeypatch):
    calls = []
    monkeypatch.setattr(_admit, "_post", lambda *a, **k: calls.append(a))
    v = superbased_sdk.admit("hello")
    assert calls == []
    assert v.allowed is True and v.degraded == "route_not_configured"
    assert v.reason == ROUTES["route_none_verdict"]["reason"]
    closed = superbased_sdk.admit("hello", fail_closed=True)
    assert closed.allowed is False and calls == []


def test_admit_route_none_warns_once_and_counts(no_route, monkeypatch, caplog):
    # A check that did not run is easy to notice (review AE-6): one warning
    # for the cause, and every call counted in diagnostics().
    monkeypatch.setattr(_admit, "_post", lambda *a, **k: pytest.fail("route none makes no call"))
    with caplog.at_level("WARNING", logger="superbased_sdk"):
        for _ in range(3):
            superbased_sdk.admit("hello")
    lines = [r.getMessage() for r in caplog.records if "admit()" in r.getMessage()]
    assert len(lines) == 1, lines
    assert "route_not_configured" in lines[0] and "no admission route is set" in lines[0]
    d = superbased_sdk.diagnostics()
    assert d["admission_degraded"] == 3
    assert "no admission route is set" in d["admission_last_error"]


def _plan(**kw):
    from superbased_sdk import _destination

    base = dict(destination="online", source="sdk_file", gateway_url="https://gw.example", online_ready=True, _key="k1.secret")
    base.update(kw)
    return _destination.Plan(**base)


def test_configure_route_announces(no_route, caplog, monkeypatch):
    with caplog.at_level(logging.INFO, logger="superbased_sdk"):
        st = _admit.configure_route(_plan(), {}, "org")
    assert (st.route, st.source) == ("org", "argument")
    assert "superbased: admission route org (argument)" in caplog.text


def test_derived_route_announced_at_first_admit(no_route, caplog, monkeypatch):
    monkeypatch.setattr(_admit, "_post", lambda *a, **k: _admit.Verdict({"allowed": True}))
    with caplog.at_level(logging.INFO, logger="superbased_sdk"):
        st = _admit.configure_route(_plan(), {}, None)
        assert (st.route, st.source) == ("org", "legacy_destination")
        assert "admission route" not in caplog.text
        superbased_sdk.admit("hi")
        superbased_sdk.admit("hi")
    assert caplog.text.count("superbased: admission route org (legacy_destination)") == 1


def test_configure_route_invalid_fails_init(no_route):
    with pytest.raises(_seam.RouteError):
        _admit.configure_route(_plan(), {"SUPERBASED_ADMISSION_ROUTE": "anywhere"}, None)


def test_configure_route_in_sdk_needs_gateway(no_route):
    with pytest.raises(ValueError) as ei:
        _admit.configure_route(_plan(gateway_url="", online_ready=False), {}, "in-sdk")
    assert "superbased-sdk setup" in str(ei.value)


def _signed_response(case_id):
    return next(c for c in VERIFY["cases"] if c["id"] == case_id)


def test_in_sdk_evaluates_locally(no_route, monkeypatch, caplog):
    case = _signed_response("accepted")
    plan = _plan(policy_key_pin=case["pin"], org_id=case["org_id"], bound_service=case["service"])
    seen = []

    def fake_fetch(method, url, headers, body):
        seen.append((method, url))
        if url.endswith("/v1/sdk/lease"):
            return 200, {}, json.dumps({"leases": [], "strict_caps": [], "refused": []}).encode()
        return 200, {"ETag": '"pr-x"'}, json.dumps(case["response"]).encode()

    monkeypatch.setattr(_admit, "_fetch", fake_fetch)
    monkeypatch.setattr(_admit, "_post", lambda *a, **k: pytest.fail("org check called"))
    with caplog.at_level(logging.INFO, logger="superbased_sdk"):
        _admit.configure_route(plan, {}, "in-sdk")
        v = superbased_sdk.admit("x" * 100)
    assert v.allowed is False and v.criterion == "prefilter.length"
    assert "superbased: admission route in-sdk (argument) - policy v7" in caplog.text
    assert superbased_sdk.admit("short").allowed is True


def test_in_sdk_judged_goes_to_org(no_route, monkeypatch):
    case = _signed_response("judged-accepted")
    plan = _plan(policy_key_pin=case["pin"], org_id=case["org_id"], bound_service=case["service"])
    monkeypatch.setattr(_admit, "_fetch", lambda m, u, h, b: (200, {}, json.dumps(case["response"]).encode()))
    posted = []

    def fake_post(url, *a, **k):
        posted.append(url)
        return _admit.Verdict({"allowed": True, "decision": "allow", "mode": "enforce"})

    monkeypatch.setattr(_admit, "_post", fake_post)
    _admit.configure_route(plan, {}, "in-sdk")
    superbased_sdk.admit("hello")
    assert posted == ["https://gw.example/v1/sdk/admit"]


def test_in_sdk_without_pin_goes_to_org(no_route, monkeypatch, caplog):
    posted = []
    monkeypatch.setattr(_admit, "_post", lambda url, *a, **k: posted.append(url) or _admit.Verdict({"allowed": True, "mode": "enforce"}))
    with caplog.at_level(logging.WARNING, logger="superbased_sdk"):
        _admit.configure_route(_plan(), {}, "in-sdk")
    assert _seam.NO_PIN_WARNING in caplog.text
    superbased_sdk.admit("hello")
    assert posted == ["https://gw.example/v1/sdk/admit"]


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


def _lease_resp(spent=0, slice_=100, enforcement="hard", expires=1_800_000_030.0, **extra):
    import datetime

    exp = datetime.datetime.fromtimestamp(expires, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    d = {
        "api_version": "1", "ttl_ms": 30000, "renew_every_ms": 10000, "skew_ms": 2000,
        "leases": [{"lease_id": "L1", "cap": {"level": "service", "scope_id": "checkout", "window": "day"}, "slice_tokens": slice_, "spent_tokens": spent, "expires_at": exp, "enforcement": enforcement}],
        "strict_caps": [], "refused": [],
    }
    d.update(extra)
    return d


def test_lease_draw_renew_and_expiry_hard_deny():
    clock = Clock()
    sent = []
    answers = [_lease_resp()]

    def post(body):
        sent.append(body)
        return answers.pop(0) if answers else None

    lc = _seam.LeaseClient(post, "0123456789abcdef", clock=clock)
    assert lc.acquire()
    assert lc.check() == ("local", "", "")
    lc.record(40)
    clock.t += 11  # past renew_every_ms: renew carries the cumulative spend
    answers.append(_lease_resp(spent=40, expires=clock.t + 30))
    assert lc.check() == ("local", "", "")
    assert sent[-1] == {"op": "renew", "instance_id": "0123456789abcdef", "leases": [{"lease_id": "L1", "spent_tokens": 40}]}
    clock.t += 40  # past expires_at - skew and the org does not answer
    verdict = lc.check()
    assert verdict == ("deny", _seam.LEASE_EXPIRED_REASON, "")


def test_lease_expiry_soft_flags():
    clock = Clock()
    answers = [_lease_resp(enforcement="soft")]
    lc = _seam.LeaseClient(lambda b: answers.pop(0) if answers else None, "0123456789abcdef", clock=clock)
    lc.acquire()
    clock.t += 40
    assert lc.check() == ("allow", "", "lease_unconfirmed")


def test_lease_unanswered_goes_to_org_until_confirmed():
    # The org has no lease route (an older server) or cannot answer: every
    # request goes to the org check, never decided locally without its caps
    # (contract 2.3); the acquire is retried once per renew interval.
    clock = Clock()
    sent = []
    answers = []

    def post(body):
        sent.append(body)
        return answers.pop(0) if answers else None

    lc = _seam.LeaseClient(post, "0123456789abcdef", clock=clock)
    assert not lc.acquire()
    assert lc.check() == ("org", "", "")
    assert len(sent) == 1  # no retry inside the renew interval
    clock.t += 11
    answers.append({"leases": [], "strict_caps": [], "refused": []})
    assert lc.check() == ("local", "", "")
    assert len(sent) == 2 and sent[-1]["op"] == "acquire"


def test_credential_without_org_id_refuses_with_next_step():
    # P3, L1a: a pin with no org_id or no bound service (an older credential
    # file) is never pulled unbound; the warning says why, the command and
    # the link.
    assert _seam.seam_credential_warning("", "org-1", "checkout") == _seam.NO_PIN_WARNING
    for org, svc, want in (("", "checkout", _seam.NO_ORG_ID_WARNING), ("org-1", "", _seam.NO_SERVICE_WARNING), ("org-1", " ", _seam.NO_SERVICE_WARNING)):
        w = _seam.seam_credential_warning("ab" * 32, org, svc)
        assert w == want
        assert "superbased-sdk setup" in w and _seam.DOCS_POLICY in w
    assert _seam.ENV_BOUND_SERVICE in _seam.NO_SERVICE_WARNING
    assert _seam.seam_credential_warning("ab" * 32, "org-1", "checkout") == ""


def test_lease_strict_caps_go_to_org():
    lc = _seam.LeaseClient(lambda b: _lease_resp(strict_caps=[{"cap": {}, "enforcement": "hard", "why": "usd_only"}]), "0123456789abcdef", clock=Clock())
    lc.acquire()
    assert lc.check()[0] == "org"


def test_lease_cap_exhausted_denies_with_next_step():
    lc = _seam.LeaseClient(lambda b: {"leases": [], "strict_caps": [], "refused": [{"cap": {}, "code": "cap_exhausted"}]}, "0123456789abcdef", clock=Clock())
    lc.acquire()
    where, reason, _ = lc.check()
    assert where == "deny" and "Limits page" in reason


def test_refusal_message_has_next_step_and_link():
    m = _seam.refusal_message("capability_mismatch", ["sdk.admission.pii"])
    assert "sdk.admission.pii" in m and "Upgrade" in m and _seam.DOCS_POLICY in m


def test_state_report_on_change_and_lease_draw_from_span(no_route, monkeypatch):
    import threading
    import time as _time
    from types import SimpleNamespace

    case = _signed_response("accepted")
    plan = _plan(policy_key_pin=case["pin"], org_id=case["org_id"], bound_service=case["service"])
    calls = []
    lock = threading.Lock()
    lease = {"renew_every_ms": 10000, "skew_ms": 2000, "strict_caps": [], "refused": [], "leases": [
        {"lease_id": "L1", "slice_tokens": 100, "spent_tokens": 0, "enforcement": "hard",
         "expires_at": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(_time.time() + 30))}]}

    def fake_fetch(method, url, headers, body):
        with lock:
            calls.append((url, body))
        if url.endswith("/v1/sdk/lease"):
            return 200, {}, json.dumps(lease).encode()
        if url.endswith("/v1/sdk/policy/state"):
            return 204, {}, b""
        return 200, {"ETag": '"pr-x"'}, json.dumps(case["response"]).encode()

    def posted(suffix):
        with lock:
            return [b for u, b in calls if u.endswith(suffix)]

    monkeypatch.setattr(_admit, "_fetch", fake_fetch)
    st = _admit.configure_route(plan, {}, "in-sdk")
    superbased_sdk.admit("hi")
    deadline = _time.monotonic() + 5
    while not posted("/v1/sdk/policy/state") and _time.monotonic() < deadline:
        _time.sleep(0.01)
    _admit.report_state(st)  # unchanged: not sent again
    reports = posted("/v1/sdk/policy/state")
    assert len(reports) == 1
    rep = json.loads(reports[0])
    assert (rep["status"], rep["route"], rep["route_source"], rep["sdk_lang"]) == ("accepted", "in-sdk", "argument", "python")
    assert rep["applied_version"] == 7 and len(rep["instance_id"]) == 16
    _admit.draw_from_span(SimpleNamespace(attributes={"gen_ai.usage.input_tokens": 30, "gen_ai.usage.output_tokens": 12}))
    _admit.release_leases()
    rel = json.loads(posted("/v1/sdk/lease")[-1])
    assert rel["op"] == "release" and rel["leases"][0]["spent_tokens"] == 42


def test_stale_warning_once_per_published_version():
    served = [_signed_response("accepted"), _signed_response("refused-token"), _signed_response("refused-token")]
    logs = []

    def fetch(method, url, headers, body):
        return 200, {}, json.dumps(served.pop(0)["response"]).encode()

    acc = _signed_response("accepted")
    c = _seam.PolicyClient("https://gw.example", "k1.s", acc["pin"], acc["org_id"], fetch, log=logs.append, service=acc["service"])
    for _ in range(3):
        c.refresh()
    assert c.version == 7
    assert logs.count(_seam.stale_line(7, 10)) == 1


# --- machine_admission: where the edge route goes, and when it calls nothing ---

MACHINE = ROUTES["machine_admission"]


def test_machine_admission_strings():
    from superbased_sdk import _destination as d

    assert (MACHINE["path"], MACHINE["degraded"], MACHINE["fix"]) == (d.ADMISSION_PATH, _admit.UNAVAILABLE, d.MACHINE_ADMISSION_FIX)
    assert MACHINE["outcomes"] == [d.DISCOVERY_NOT_ASKED, d.DISCOVERY_REFUSED, d.DISCOVERY_FAILED, d.DISCOVERY_ANSWERED]
    assert (MACHINE["refused_why"], MACHINE["unavailable_why"], MACHINE["reason"], MACHINE["init_warning"]) == (
        d.MACHINE_REFUSED_WHY, d.MACHINE_UNAVAILABLE_WHY, d.MACHINE_REASON, d.MACHINE_INIT_WARNING)
    for e in MACHINE["examples"]:
        assert d.MACHINE_REASON.replace("{why}", e["why"]) == e["reason"]
        assert d.MACHINE_INIT_WARNING.replace("{route}", e["route"]).replace("{why}", e["why"]) == e["init_warning"]
    assert _admit.degraded_fix(_admit.UNAVAILABLE, 0, "") == d.MACHINE_ADMISSION_FIX
    assert (MACHINE["recheck_seconds"], MACHINE["recovered"]) == (d.MACHINE_RECHECK_SECONDS, d.MACHINE_RECOVERED)


@pytest.mark.parametrize("case", MACHINE["cases"], ids=lambda c: c["id"])
def test_machine_admission_cases(case):
    from superbased_sdk import _destination as d

    got = d.machine_admission(case["node_url"], case["outcome"], case["local"])
    assert got == (case["expect"]["url"], case["expect"]["why"])


@pytest.mark.parametrize("case", MACHINE["init_cases"], ids=lambda c: c["id"])
def test_machine_admission_init_cases(case, no_route, dead_url, monkeypatch, caplog):
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from superbased_sdk import _destination as d

    monkeypatch.setenv("SUPERBASED_DISCOVER", "1")
    want = case["expect"]
    why = MACHINE[want["why"]].replace("{node_url}", dead_url)
    line = MACHINE["init_warning"].replace("{route}", want["route"]).replace("{why}", why)
    with caplog.at_level(logging.WARNING, logger="superbased_sdk"):
        superbased_sdk.init(exporter=InMemorySpanExporter(), destination=case["destination"], node_url=dead_url)
        assert d.discovery_refused(dead_url)
        assert caplog.text.count(line) == (1 if want["warned"] else 0)
        vs = [superbased_sdk.admit("hi", fail_closed=case["fail_closed"]) for _ in range(2)]
    reason = MACHINE["reason"].replace("{why}", why)
    for v in vs:
        assert (v.allowed, v.degraded, v.http_status) == (want["allowed"], want["degraded"], want["http_status"])
        assert v.reason == reason and v.error == reason
    # Said once at init; admit() makes no call (a call would be client-transport).
    assert caplog.text.count(line) == 1
    assert superbased_sdk.diagnostics()["admission_degraded"] == 2


def test_machine_admission_recheck_case(no_route, dead_url, monkeypatch, caplog):
    """A machine that comes up after init() is found by a background re-ask,
    and admit() then asks it."""
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from conftest import Stub
    from superbased_sdk import _destination as d

    c = MACHINE["recheck_case"]
    monkeypatch.setenv("SUPERBASED_DISCOVER", "1")
    superbased_sdk.init(exporter=InMemorySpanExporter(), destination=c["destination"], node_url=dead_url)
    assert d.discovery_refused(dead_url)
    # The machine comes up at the node URL.
    machine = Stub(port=int(dead_url.rsplit(":", 1)[1]))
    try:
        machine.route("GET", d.DISCOVERY_PATH, {"api_version": 1, "destination": "local", "local": {"admission_url": dead_url + MACHINE["path"]}})
        machine.route("POST", MACHINE["path"], c["machine_answer"])
        monkeypatch.setattr(d, "MACHINE_RECHECK_SECONDS", 0)
        with caplog.at_level(logging.INFO, logger="superbased_sdk"):
            v = superbased_sdk.admit("hi", fail_closed=c["fail_closed"])
            assert (v.allowed, v.degraded) == (c["expect"]["while_down"]["allowed"], c["expect"]["while_down"]["degraded"])
            deadline = time.monotonic() + 5
            while not _admit._machine_admission_url()[0]:
                assert time.monotonic() < deadline, "the re-ask never found the machine"
                time.sleep(0.01)
            v = superbased_sdk.admit("hi", fail_closed=c["fail_closed"])
        assert (v.allowed, v.degraded) == (c["expect"]["after"]["allowed"], c["expect"]["after"]["degraded"])
        assert machine.paths("POST") == [MACHINE["path"]]
        assert caplog.text.count(MACHINE["recovered"].replace("{url}", dead_url + MACHINE["path"])) == 1
    finally:
        machine.close()
