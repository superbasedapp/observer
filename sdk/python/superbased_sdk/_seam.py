"""The AI Apps governance seam on the SDK side (contract
docs/plans/ai-apps-seam-build-contract-2026-12-02.md sections 2.2, 2.3, 2.5
and 2.7). Standard library only.

- ``resolve_route``: the ``admission_route`` setting (``in-sdk``, ``org``,
  ``edge``, ``both``; unconfigured is ``none``: no check, no network call).
- ``verify_policy``: the seven-step check of a ``GET /v1/sdk/policy`` answer
  (body hash, pinned key, Ed25519 over the bound v2 message, binding, version
  floor, strict decode, SDK capability tokens).
- ``evaluate``: the deterministic v1 subset run in-process (mode, applies_to,
  allow.models / allow.providers, rate.per_instance, empty text and
  prefilter.max_message_bytes). A body needing an unadvertised token is
  refused; a judged body goes to the org check.
- ``PolicyClient`` and ``LeaseClient``: the pull (ETag) and the token-cap
  lease client.

Every refusal or unavailable message says why, the next step and where (D8).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

# --- routes (2.7) -----------------------------------------------------------------

IN_SDK, ORG, EDGE, BOTH, NONE = "in-sdk", "org", "edge", "both", "none"
ROUTES = (IN_SDK, ORG, EDGE, BOTH)
SRC_ARGUMENT, SRC_ENV, SRC_SDK_FILE, SRC_LEGACY, SRC_DEFAULT = "argument", "env", "sdk_file", "legacy_destination", "default"
ENV_ROUTE = "SUPERBASED_ADMISSION_ROUTE"
ENV_PIN = "SUPERBASED_POLICY_KEY_PIN"
ENV_ORG_ID = "SUPERBASED_ORG_ID"
# The app an SDK key given by argument or environment is bound to (the
# SDK-held file's service and environment_id lines otherwise).
ENV_BOUND_SERVICE = "SUPERBASED_BOUND_SERVICE"
ENV_BOUND_ENVIRONMENT_ID = "SUPERBASED_BOUND_ENVIRONMENT_ID"
DOCS_ROUTE = "https://superbased.app/docs/sdk#admission-route"
DOCS_POLICY = "https://superbased.app/docs/sdk#in-sdk-policy"

ATTR_ROUTE = "sbo.admission.route"
ATTR_ROUTE_SOURCE = "sbo.admission.route_source"
ATTR_POLICY_VERSION = "sbo.admission.policy_version"

ROUTE_NOT_CONFIGURED = "route_not_configured"
ROUTE_NONE_REASON = "admission is not configured: run superbased-sdk setup or set SUPERBASED_ADMISSION_ROUTE"
ROUTE_ORG_MISSING = (
    "admission goes to the organization, but the gateway address or SDK key is missing: run superbased-sdk setup, "
    "or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY"
)

_LEGACY = {
    "online": (ORG, ("argument", "env", "sdk_file", "inferred")),
    "local": (EDGE, ("argument", "env", "sdk_file")),
    "both": (BOTH, ("argument", "env", "sdk_file")),
}


class RouteError(ValueError):
    """An admission_route value that is not a route: init fails (no fallback)."""


def resolve_route(
    argument: Optional[str],
    env_value: Optional[str],
    sdk_file_value: Optional[str],
    destination: str,
    destination_source: str,
) -> Tuple[str, str]:
    """(route, route_source) under the resolution table of contract 2.7
    (sdk/contract/admission-route-cases.json)."""
    for raw, src, where in (
        (argument, SRC_ARGUMENT, "init(admission_route=)"),
        (env_value, SRC_ENV, ENV_ROUTE),
        (sdk_file_value, SRC_SDK_FILE, "the SDK-held file's admission_route= line"),
    ):
        v = (raw or "").strip().lower()
        if not v:
            continue
        if v not in ROUTES:
            raise RouteError(
                f"{where} is {raw!r}, which is not an admission route: set it to one of "
                f"{', '.join(ROUTES)} (run superbased-sdk setup to write it for you); see {DOCS_ROUTE}"
            )
        return v, src
    legacy = _LEGACY.get((destination or "").strip().lower())
    if legacy and destination_source in legacy[1]:
        return legacy[0], SRC_LEGACY
    return NONE, SRC_DEFAULT


def announce_line(route: str, route_source: str, policy_version: int = 0) -> str:
    """The one init log line (contract 2.7, exact text)."""
    line = f"superbased: admission route {route} ({route_source})"
    if policy_version > 0:
        line += f" - policy v{policy_version}"
    return line


def stale_line(applied: int, published: int) -> str:
    return f"superbased: admission policy v{applied} applied, the organization published v{published}"


# --- Go-compatible text helpers -----------------------------------------------------

# Go's unicode.IsSpace set (strings.TrimSpace), which the org engine trims with.
GO_SPACE = frozenset("\t\n\v\f\r \u0085                 　")


def go_trim_space(s: str) -> str:
    i, j = 0, len(s)
    while i < j and s[i] in GO_SPACE:
        i += 1
    while j > i and s[j - 1] in GO_SPACE:
        j -= 1
    return s[i:j]


def utf8_len(s: str) -> int:
    return len(s.encode("utf-8", "replace"))


# --- strict body decode -----------------------------------------------------------

_TOP = {
    "mode": str, "strict": bool, "scope": str, "secret_remote_judge": str, "judge_chunk_bytes": int,
    "judge_chunk_overlap_bytes": int, "prefilter": dict, "criteria": list, "normalize": bool,
    "scan_tool_results": bool, "applies_to": dict, "heuristics": str, "order": list, "chain": bool,
    "allow": dict, "rate": dict,
}
_PREFILTER = {"allow": list, "deny": list, "max_message_bytes": int}
_CRITERION = {
    "id": str, "type": str, "name": str, "definition": str, "topics": list, "decision": str, "severity": str,
    "fail_mode": str, "timeout_ms": int, "categories": list, "action": str,
}
_SELECTOR = {"services": list, "keys": list, "models": list, "tags": list}
_ALLOW = {"models": list, "providers": list}
_RATE = {"per_instance": dict}
_PER_INSTANCE = {"requests": int, "window_seconds": int}


class UnknownField(ValueError):
    pass


def _check(obj: Any, schema: Mapping[str, type], where: str) -> Dict[str, Any]:
    if obj is None:
        return {}
    if not isinstance(obj, dict):
        raise UnknownField(f"{where} is not an object")
    for k, v in obj.items():
        t = schema.get(k)
        if t is None:
            raise UnknownField(f"{where}.{k} is not a known field")
        if v is None:
            continue
        if t is int and (isinstance(v, bool) or not isinstance(v, int)):
            raise UnknownField(f"{where}.{k} is not an integer")
        if t is not int and not isinstance(v, t):
            raise UnknownField(f"{where}.{k} has the wrong type")
    return obj


def decode_body(raw: Any) -> Dict[str, Any]:
    """The policy body as a dict, strictly: an unknown field (at any level)
    or a wrong type raises UnknownField (reject code ``unknown_field``)."""
    try:
        body = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    except ValueError as exc:
        raise UnknownField(f"the policy body is not JSON ({exc})") from None
    _check(body, _TOP, "policy")
    _check(body.get("prefilter"), _PREFILTER, "prefilter")
    for i, c in enumerate(body.get("criteria") or []):
        _check(c, _CRITERION, f"criteria[{i}]")
    _check(body.get("applies_to"), _SELECTOR, "applies_to")
    _check(body.get("allow"), _ALLOW, "allow")
    _check(body.get("rate"), _RATE, "rate")
    _check((body.get("rate") or {}).get("per_instance"), _PER_INSTANCE, "rate.per_instance")
    return body


# --- capability tokens (2.5; generated table: admission-sdk-capabilities.json) ------

CAP_V1 = "sdk.admission.v1"
CAP_ALLOWLIST_RATE = "admission.allowlist_rate"
CAP_JUDGE = "judge"
CAP_UNKNOWN = "sdk.admission.unknown"
ADVERTISED = (CAP_ALLOWLIST_RATE, CAP_V1)
KNOWN_CRITERION_TYPES = frozenset(("custom", "denied_topics", "external", "jailbreak", "pii", "secrets", "valid_use_case"))

# (token, when, fields_or_types): the declarative rows, in the generated order.
CAP_ROWS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (CAP_V1, "always", ()),
    (CAP_ALLOWLIST_RATE, "field_set", ("allow", "rate")),
    (CAP_JUDGE, "criterion_type", ("valid_use_case", "custom")),
    (CAP_JUDGE, "secret_remote_judge_on", ()),
    (CAP_JUDGE, "criterion_field_set", ("fail_mode", "timeout_ms")),
    ("sdk.admission.denied_topics", "criterion_type", ("denied_topics",)),
    ("sdk.admission.jailbreak", "criterion_type", ("jailbreak",)),
    ("sdk.admission.jailbreak", "field_set", ("heuristics",)),
    ("sdk.admission.pii", "criterion_type", ("pii",)),
    ("sdk.admission.secrets", "criterion_type", ("secrets",)),
    (CAP_UNKNOWN, "detector_fields_on_other_type", ()),
    ("sdk.admission.external", "criterion_type", ("external",)),
    ("sdk.admission.prefilter_regex", "prefilter_field_set", ("allow", "deny")),
    ("sdk.admission.normalize", "field_set", ("normalize",)),
    ("sdk.admission.tool_results", "field_set", ("scan_tool_results",)),
    ("sdk.admission.order", "field_set", ("order", "chain")),
    (CAP_UNKNOWN, "criterion_type_unknown", ()),
)


def _set(v: Any) -> bool:
    return v not in (None, False, 0, "", [], {})


def required_caps(body: Mapping[str, Any]) -> List[str]:
    """The SDK tokens ``body`` needs, sorted and deduplicated."""
    crits = [c for c in (body.get("criteria") or []) if isinstance(c, Mapping)]
    pre = body.get("prefilter") or {}

    def ctype(c: Mapping[str, Any]) -> str:
        return go_trim_space(str(c.get("type") or ""))

    out = set()
    for token, when, arg in CAP_ROWS:
        if when == "always":
            hit = True
        elif when == "field_set":
            hit = any(_set(body.get(k)) for k in arg)
        elif when == "secret_remote_judge_on":
            s = go_trim_space(str(body.get("secret_remote_judge") or "")).lower()
            hit = s not in ("", "allow")
        elif when == "prefilter_field_set":
            hit = any(_set(pre.get(k)) for k in arg)
        elif when == "criterion_type":
            hit = any(ctype(c) in arg for c in crits)
        elif when == "criterion_field_set":
            hit = any(_set(c.get(k)) for c in crits for k in arg)
        elif when == "criterion_type_unknown":
            hit = any(ctype(c) not in KNOWN_CRITERION_TYPES for c in crits)
        elif when == "detector_fields_on_other_type":
            hit = any(ctype(c) not in ("pii", "secrets") and (_set(c.get("categories")) or _set(c.get("action"))) for c in crits)
        else:  # pragma: no cover - the table is closed
            hit = False
        if hit:
            out.add(token)
    return sorted(out)


def plan_for(body_raw: Any, advertised: Sequence[str] = ADVERTISED) -> Dict[str, Any]:
    """What this SDK does with a body: ``{"outcome": "local"|"route_to_org"|
    "refuse_policy", "reject_code", "missing_capabilities", "body"}``."""
    try:
        body = decode_body(body_raw)
    except UnknownField:
        return {"outcome": "refuse_policy", "reject_code": "unknown_field", "missing_capabilities": [], "body": None}
    adv = set(advertised) | {CAP_JUDGE}
    req = required_caps(body)
    missing = [t for t in req if t not in adv]
    if missing:
        code = "unknown_field" if CAP_UNKNOWN in missing else "capability_mismatch"
        return {"outcome": "refuse_policy", "reject_code": code, "missing_capabilities": missing, "body": body}
    if CAP_JUDGE in req:
        return {"outcome": "route_to_org", "reject_code": "", "missing_capabilities": [], "body": body}
    return {"outcome": "local", "reject_code": "", "missing_capabilities": [], "body": body}


def refusal_message(reject_code: str, missing: Sequence[str]) -> str:
    """The warning for a refused policy (D8: why, next step, where)."""
    if reject_code == "unknown_field":
        why = "the organization's AI app policy uses a field this SDK version does not know"
    else:
        why = "the organization's AI app policy uses checks this SDK cannot run in-process (" + ", ".join(missing) + ")"
    return (
        f"superbased: {why}; requests are checked by the organization instead. Upgrade the superbased SDK, "
        f"or set admission_route=org to make that explicit; see {DOCS_POLICY}"
    )


# --- local evaluation (2.5) ---------------------------------------------------------


def parse_mode(s: Any) -> str:
    v = go_trim_space(str(s or "")).lower()
    if v in ("off", "disabled"):
        return "off"
    if v == "enforce":
        return "enforce"
    return "observe"


def _one(lst: Optional[Sequence[str]], v: str) -> bool:
    v = go_trim_space(v or "")
    if not lst or not v:
        return True
    for x in lst:
        x = go_trim_space(str(x))
        if x == "*" or x.lower() == v.lower():
            return True
    return False


def selector_applies(sel: Optional[Mapping[str, Any]], req: Mapping[str, Any]) -> bool:
    """The engine's SelectorApplies (pipeline.go)."""
    if not sel:
        return True
    models = _one(sel.get("models"), req.get("model") or "")
    for m in req.get("models") or []:
        if models:
            break
        if go_trim_space(m or ""):
            models = _one(sel.get("models"), m)
    if not _one(sel.get("services"), req.get("service") or "") or not _one(sel.get("keys"), req.get("key_id") or "") or not models:
        return False
    tags_sel, tags = sel.get("tags") or [], req.get("tags") or []
    if not tags_sel or not tags:
        return True
    return any(_one(tags_sel, t) for t in tags)


def allow_match(lst: Sequence[str], v: str) -> bool:
    v = go_trim_space(v or "").lower()
    if not v:
        return False
    for e in lst:
        e = go_trim_space(str(e)).lower()
        if e.endswith("*"):
            if v.startswith(e[:-1]):
                return True
        elif e == v:
            return True
    return False


class RateBucket:
    """rate.per_instance: a token bucket per running process."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._tokens: Optional[float] = None
        self._at = 0.0
        self._shape: Tuple[int, int] = (0, 0)

    def take(self, requests: int, window_seconds: int) -> int:
        """0 when a token was taken, else retry_after_ms (the node engine's
        InstanceRateLimiter + RateResult: the wait truncated to nanoseconds,
        rounded up to milliseconds, at least 1). A rate with no requests or
        no window admits."""
        if requests <= 0 or window_seconds <= 0:
            return 0
        with self._lock:
            now = self._clock()
            rate = requests / float(window_seconds)
            if self._tokens is None or self._shape != (requests, window_seconds):
                self._tokens, self._shape = float(requests), (requests, window_seconds)
            else:
                self._tokens = min(float(requests), self._tokens + (now - self._at) * rate)
            self._at = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return 0
            wait_ns = int((1.0 - self._tokens) / rate * 1e9)
            return max(1, int(math.ceil(wait_ns / 1e6)))


def _verdict(allowed: bool, decision: str, severity: str, mode: str, criterion: str = "", reason: str = "", degraded: str = "", retry: int = 0) -> Dict[str, Any]:
    return {
        "outcome": "decided", "allowed": allowed, "decision": decision, "severity": severity, "criterion": criterion,
        "reason": reason, "degraded": degraded, "mode": mode, "retry_after_ms": retry,
    }


def evaluate(body: Mapping[str, Any], req: Mapping[str, Any], bucket: Optional[RateBucket] = None) -> Dict[str, Any]:
    """The verdict of the v1 subset for a decoded body this SDK may run
    (plan_for(...)["outcome"] == "local")."""
    mode = parse_mode(body.get("mode"))
    if mode == "off":
        return _verdict(True, "allow", "info", "off")

    def done(decision: str, severity: str, criterion: str = "", reason: str = "", degraded: str = "", retry: int = 0) -> Dict[str, Any]:
        allowed = True if mode != "enforce" else decision in ("allow", "flag")
        return _verdict(allowed, decision, severity, mode, criterion, reason, degraded, retry)

    if not selector_applies(body.get("applies_to"), req):
        return done("allow", "info", reason="policy does not apply to this request (applies_to)")
    allow = body.get("allow") or {}
    if allow.get("models"):
        # Every model the call may run on must be allowed; naming none is a deny.
        models = [m for m in [req.get("model") or ""] + list(req.get("models") or []) if go_trim_space(m or "")]
        if not models:
            # Naming none has its own reason (E2E-13), an end user's text: it names
            # no developer step; the dashboard says to pass the model to admit().
            return done("deny", "warn", "allow.model", "This request named no model, and this app allows only listed models.")
        if not all(allow_match(allow["models"], m) for m in models):
            return done("deny", "warn", "allow.model", "This model is not allowed for this app.")
    if allow.get("providers") and not allow_match(allow["providers"], req.get("provider") or ""):
        return done("deny", "warn", "allow.provider", "This provider is not allowed for this app.")
    text = go_trim_space(str(req.get("text") or ""))
    limit = int((body.get("prefilter") or {}).get("max_message_bytes") or 0)
    if limit > 0 and utf8_len(text) > limit:
        return done("deny", "warn", "prefilter.length", "Request exceeds the maximum allowed length.", "prefiltered")
    # rate.per_instance last, and only for a request nothing refused: a
    # refused request never draws from the bucket (the node engine's order).
    per = (body.get("rate") or {}).get("per_instance")
    if per and bucket is not None:
        retry = bucket.take(int(per.get("requests") or 0), int(per.get("window_seconds") or 0))
        if retry:
            return done("deny", "warn", "rate.instance", "Too many requests from this app instance; retry shortly.", retry=retry)
    return done("allow", "info", degraded="empty-text" if text == "" else "")


# --- Ed25519 verify (finding L2: exactly Go's crypto/ed25519.Verify) -----------------
#
# A pure statement of Go's algorithm, used always (never the optional
# cryptography package, whose verdicts follow its OpenSSL build), giving the
# outcomes policy-verify-cases.json pins (its ed25519-* cases): the public key decodes
# as Go's edwards25519 Point.SetBytes does (y reduced mod p, so a
# non-canonical y is accepted; x = 0 with the sign bit set is accepted; small
# order is not checked: the pin trusts the key), S must be below the group
# order L, and R is compared byte for byte with the canonical encoding of
# [S]B - [k]A, so a non-canonical R or a small-order R that is not that point
# never verifies.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

_Point = Tuple[int, int, int, int]
_IDENTITY: _Point = (0, 1, 1, 0)


def _add(a: _Point, b: _Point) -> _Point:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % _P
    B = (y1 + x1) * (y2 + x2) % _P
    C = 2 * t1 * t2 * _D % _P
    D = 2 * z1 * z2 % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s: int, p: _Point) -> _Point:
    q = _IDENTITY
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _decode_go(s: bytes) -> Optional[_Point]:
    """Go's Point.SetBytes: y from the low 255 bits reduced mod p (a
    non-canonical y is accepted), x the root whose low bit is the sign bit
    (x = 0 keeps 0 whatever the sign bit); None when no x exists."""
    if len(s) != 32:
        return None
    raw = int.from_bytes(s, "little")
    sign = raw >> 255
    y = (raw & ((1 << 255) - 1)) % _P
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x2 = u * pow(v, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if x & 1:
        x = _P - x  # the non-negative root, as Go's SqrtRatio gives
    if sign:
        x = (_P - x) % _P
    return (x, y, 1, x * y % _P)


def _encode(p: _Point) -> bytes:
    """The canonical encoding of p."""
    zi = pow(p[2], _P - 2, _P)
    x, y = p[0] * zi % _P, p[1] * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_B = _decode_go((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))


def _ed25519_verify_pure(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Go's crypto/ed25519.Verify in pure Python."""
    if len(pub) != 32 or len(sig) != 64 or sig[63] & 224 or _B is None:
        return False
    a = _decode_go(pub)
    if a is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    neg_a = ((_P - a[0]) % _P, a[1], a[2], (_P - a[3]) % _P)
    r = _add(_mul(s, _B), _mul(k, neg_a))
    return _encode(r) == sig[:32]


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Ed25519 verification with Go's crypto/ed25519.Verify outcomes.

    Always the pure verifier above, never the optional cryptography package:
    its verdict on the edge encodings (small-order and non-canonical keys,
    small-order R) follows the OpenSSL build it links, the defect Node 24
    exposed in the TypeScript SDK (L-458). The admission policy is small, so
    the pure path's cost does not matter."""
    return _ed25519_verify_pure(pub, msg, sig)


# --- policy verification (2.2) -------------------------------------------------------

_CAP_GRAMMAR = re.compile(r"^[a-z][a-z0-9_.]{0,63}$")


def _b64url(s: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def pin_for(org_policy_public_key: str) -> str:
    """The pin setup writes for a minted org policy key: hex(sha256(raw key));
    "" for an absent or unusable key (only an authenticated mint answer is
    ever pinned, never a pull)."""
    import hashlib

    try:
        raw = _b64url((org_policy_public_key or "").strip())
    except (ValueError, TypeError):
        return ""
    return hashlib.sha256(raw).hexdigest() if len(raw) == 32 else ""


def _lp(buf: bytearray, s: str) -> None:
    b = s.encode("utf-8")
    buf += len(b).to_bytes(8, "big") + b


def signing_message(r: Mapping[str, Any], binding: Optional[Mapping[str, Any]]) -> bytes:
    caps = r.get("required_capabilities") or []
    for c in caps:
        if not isinstance(c, str) or not _CAP_GRAMMAR.match(c):
            raise ValueError("capability fails the grammar")
    norm = sorted(set(caps))
    buf = bytearray(b"sbo-policy-resource-v2" if binding is not None else b"sbo-policy-resource-v1")
    for f in (str(r.get("id") or ""), str(int(r.get("version") or 0)), str(r.get("family") or ""), str(r.get("compiler_version") or ""), str(r.get("body_hash") or ""), str(r.get("selectors_json") or "")):
        _lp(buf, f)
    _lp(buf, str(len(norm)))
    for c in norm:
        _lp(buf, c)
    if binding is not None:
        for k in ("org_id", "subject", "target"):
            _lp(buf, str(binding.get(k) or ""))
    return bytes(buf)


def sdk_app_subject(service: str, environment_id: str) -> str:
    return "sdk-app:" + go_trim_space(service or "").lower() + "|" + go_trim_space(environment_id or "")


FAMILY = "admission.input"


def verify_policy(
    response: Mapping[str, Any],
    pin: str,
    org_id: str,
    service: str,
    environment_id: str = "",
    last: Optional[Mapping[str, Any]] = None,
    advertised: Sequence[str] = ADVERTISED,
) -> Dict[str, Any]:
    """Steps 1-7 of contract 2.2 over one 200 answer, against what the SDK
    holds from setup: the pin, the org and the app the key is bound to
    (``service``, ``environment_id``). With no pin, org or service held the
    pull is refused (no_pin) before anything is verified. Returns ``status``
    (accepted, none, verify_failed, key_changed, capability_mismatch,
    no_pin), ``reject_code``, ``missing_capabilities``, ``version``,
    ``digest``, ``judged`` and, when accepted, ``body`` and ``service`` (the
    verified bound service, the applies_to subject of every local check)."""
    out: Dict[str, Any] = {"status": "", "reject_code": "", "missing_capabilities": [], "version": 0, "digest": "", "judged": False, "body": None, "service": ""}
    r = response.get("resource")
    if r is None:
        out["status"] = "none"
        return out
    if not pin or not org_id or not go_trim_space(service or ""):
        out.update(status="no_pin", reject_code="no_pin")
        return out
    body = str(r.get("body") or "")
    if hashlib.sha256(body.encode("utf-8")).hexdigest() != r.get("body_hash"):
        out.update(status="verify_failed", reject_code="body_hash")
        return out
    try:
        pub = _b64url(str(r.get("public_key") or ""))
    except Exception:  # noqa: BLE001
        pub = b""
    if hashlib.sha256(pub).hexdigest() != pin.strip().lower():
        out.update(status="key_changed", reject_code="key_changed")
        return out
    binding = r.get("binding")
    try:
        msg = signing_message(r, binding if isinstance(binding, Mapping) else None)
        sig = _b64url(str(r.get("signature") or ""))
    except Exception:  # noqa: BLE001
        out.update(status="verify_failed", reject_code="signature")
        return out
    if not ed25519_verify(pub, msg, sig):
        out.update(status="verify_failed", reject_code="signature")
        return out
    # Step 4: the signed binding names the held org and app; the unsigned
    # answer must name that same app (it never chooses the subject).
    want_subject = sdk_app_subject(service, environment_id)
    answered = sdk_app_subject(str(response.get("service") or ""), str(response.get("environment_id") or ""))
    if (
        not isinstance(binding, Mapping)
        or binding.get("org_id") != org_id
        or binding.get("subject") != want_subject
        or (binding.get("target") or "")
        or answered != want_subject
    ):
        out.update(status="verify_failed", reject_code="binding")
        return out
    if r.get("family") != FAMILY or response.get("family") != FAMILY:
        out.update(status="verify_failed", reject_code="family")
        return out
    version = int(r.get("version") or 0)
    digest = hashlib.sha256(signing_message(r, None)).hexdigest()
    if last:
        lv, ld = int(last.get("version") or 0), str(last.get("digest") or "")
        if version < lv or (version == lv and digest != ld):
            out.update(status="verify_failed", reject_code="version_replay")
            return out
    p = plan_for(body, advertised)
    if p["outcome"] == "refuse_policy":
        out.update(status="capability_mismatch", reject_code=p["reject_code"], missing_capabilities=p["missing_capabilities"])
        return out
    out.update(status="accepted", version=version, digest=digest, judged=p["outcome"] == "route_to_org", body=p["body"], service=str(response.get("service") or ""))
    return out


NO_PIN_WARNING = "superbased: in-SDK checks need the organization's key: run superbased-sdk setup again"
# P3 (operator, 2026-12-02): a credential file with a pin and no org_id (an
# older file) never pulls a policy unbound; D8: why, the command, the link.
NO_ORG_ID_WARNING = "superbased: in-SDK checks need the organization id, and this SDK credential file has none (it predates in-SDK policy); requests are checked by the organization instead. Re-run setup: superbased-sdk setup; see " + DOCS_POLICY
# Finding L1a: the signed policy is checked against the app the key is bound
# to, so with none known the pull is refused, never verified against the
# server's unsigned answer alone; D8: why, the command, the link.
NO_SERVICE_WARNING = (
    "superbased: in-SDK checks need the app this SDK key is bound to, and none is known (the SDK credential file "
    "predates key binding, and SUPERBASED_BOUND_SERVICE is not set); requests are checked by the organization instead. "
    "Re-run setup: superbased-sdk setup; see " + DOCS_POLICY
)


def seam_credential_warning(pin: str, org_id: str, service: str = "") -> str:
    """The warning for an in-SDK route missing its pin, org id or bound
    service ("" when all are set). Any missing, the policy pull refuses
    (no_pin) and requests go to the organization: the binding check is never
    skipped."""
    if not pin:
        return NO_PIN_WARNING
    if not org_id:
        return NO_ORG_ID_WARNING
    if not go_trim_space(service or ""):
        return NO_SERVICE_WARNING
    return ""
KEY_CHANGED_WARNING = "superbased: the organization's signing key changed: re-run superbased-sdk setup to trust the new key"


# --- policy client -------------------------------------------------------------------

Fetch = Callable[[str, str, Mapping[str, str], Optional[bytes]], Tuple[int, Mapping[str, str], bytes]]


# --- the version-replay floor on disk (finding L1c) ---------------------------------
#
# The last accepted version and content digest per organization and subject,
# kept next to the SDK-held credential file (<credential file>.policy-floor),
# owner-only like it, and shared by every SDK (the same JSON):
# {"floors":{"<org_id>|<subject>":{"version":7,"digest":"<hex>"}}}. A
# missing, unreadable or corrupt file is no floor; a write never lowers a
# floor already on disk.

POLICY_FLOOR_SUFFIX = ".policy-floor"
_FLOOR_LIMIT = 64 << 10


def policy_floor_path(credential_path: str) -> str:
    """Where the floor for the credential file at ``credential_path`` lives."""
    return credential_path + POLICY_FLOOR_SUFFIX if credential_path else ""


def policy_floor_key(org_id: str, subject: str) -> str:
    return org_id + "|" + subject


def _read_floors(path: str) -> Dict[str, Dict[str, Any]]:
    import os
    import stat

    if not path:
        return {}
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _FLOOR_LIMIT:
            return {}
        with open(path, "rb") as fh:
            doc = json.loads(fh.read(_FLOOR_LIMIT + 1).decode("utf-8"))
    except (OSError, ValueError):
        return {}
    floors = doc.get("floors") if isinstance(doc, dict) else None
    if not isinstance(floors, dict):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for k, v in floors.items():
        if isinstance(v, dict) and isinstance(v.get("version"), int) and not isinstance(v.get("version"), bool) and isinstance(v.get("digest"), str):
            out[str(k)] = {"version": int(v["version"]), "digest": v["digest"]}
    return out


def read_policy_floor(path: str, key: str) -> Optional[Dict[str, Any]]:
    """The floor held for ``key`` ({"version","digest"}), None when none."""
    f = _read_floors(path).get(key)
    return f if f and f["version"] > 0 else None


def write_policy_floor(path: str, key: str, version: int, digest: str) -> None:
    """Record ``key``'s floor: merged with the file's other keys, never
    lowering a higher floor already there, written to an owner-only
    temporary file and renamed over the old one. Raises OSError."""
    import os

    if not path:
        return
    floors = _read_floors(path)
    have = floors.get(key)
    if have and have["version"] > version:
        return
    floors[key] = {"version": int(version), "digest": digest}
    raw = json.dumps({"floors": floors}, separators=(",", ":")).encode("utf-8")
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    tmp = path + ".tmp-" + os.urandom(6).hex()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class PolicyClient:
    """Pulls ``GET /v1/sdk/policy`` with ETag, verifies, and holds the last
    accepted body. A refused delivery keeps the last accepted one. The
    replay floor (the highest version accepted for the held subject) is read
    from ``floor_path`` at start and raised there on every accept."""

    def __init__(
        self,
        gateway_url: str,
        key: str,
        pin: str,
        org_id: str,
        fetch: Fetch,
        advertised: Sequence[str] = ADVERTISED,
        log: Callable[[str], None] = lambda s: None,
        *,
        service: str = "",
        environment_id: str = "",
        floor_path: str = "",
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self._key = key
        self.pin = (pin or "").strip().lower()
        self.org_id = org_id
        self.service = go_trim_space(service or "")
        self.environment_id = go_trim_space(environment_id or "")
        self.floor_path = floor_path
        self.floor: Optional[Dict[str, Any]] = None
        if self.pin and self.org_id and self.service:
            self.floor = read_policy_floor(floor_path, self._floor_key())
        self._fetch = fetch
        self.advertised = tuple(advertised)
        self._log = log
        self._lock = threading.Lock()
        self.etag = ""
        self.accepted: Optional[Dict[str, Any]] = None  # {"version","digest","body","judged"}
        self.status = "none"
        self.reject_code = ""
        self.missing: List[str] = []
        self._stale_warned = 0  # the newest published version already warned about

    @property
    def version(self) -> int:
        return int(self.accepted["version"]) if self.accepted else 0

    def _floor_key(self) -> str:
        return policy_floor_key(self.org_id, sdk_app_subject(self.service, self.environment_id))

    def _raise_floor(self, version: int, digest: str) -> None:
        if self.floor and self.floor["version"] == version and self.floor["digest"] == digest:
            return
        self.floor = {"version": version, "digest": digest}
        try:
            write_policy_floor(self.floor_path, self._floor_key(), version, digest)
        except OSError as exc:
            self._log(
                f"superbased: the accepted policy version could not be recorded in {self.floor_path} ({exc}), so a restart "
                f"does not remember it; check that folder is writable (see {DOCS_POLICY})"
            )

    def refresh(self) -> str:
        """One pull. Returns the status."""
        hdrs = {"Authorization": "Bearer " + self._key, "Accept": "application/json"}
        if self.etag:
            hdrs["If-None-Match"] = self.etag
        try:
            status, rh, raw = self._fetch("GET", self.gateway_url + "/v1/sdk/policy?family=admission.input", hdrs, None)
        except Exception as exc:  # noqa: BLE001
            self._log(f"superbased: the AI app policy could not be fetched ({exc}); requests go to the organization's check until it can (see {DOCS_POLICY})")
            return self.status
        if status == 304:
            return self.status
        if status != 200:
            self._log(f"superbased: the organization answered {status} to the policy pull; requests go to the organization's check (see {DOCS_POLICY})")
            return self.status
        try:
            resp = json.loads(raw.decode("utf-8"))
        except ValueError:
            return self.status
        with self._lock:
            res = verify_policy(resp, self.pin, self.org_id, self.service, self.environment_id, self.floor, self.advertised)
            self.status, self.reject_code, self.missing = res["status"], res["reject_code"], res["missing_capabilities"]
            etag = {k.lower(): v for k, v in rh.items()}.get("etag", "")
            if res["status"] == "accepted":
                self.accepted = {k: res[k] for k in ("version", "digest", "body", "judged", "service")}
                self.etag = etag
                self._raise_floor(int(res["version"]), str(res["digest"]))
            elif res["status"] == "none":
                self.accepted, self.etag = None, etag
            elif res["status"] == "no_pin":
                self._log(NO_PIN_WARNING)
            elif res["status"] == "key_changed":
                self._log(KEY_CHANGED_WARNING)
            elif res["status"] == "capability_mismatch":
                self._log(refusal_message(res["reject_code"], res["missing_capabilities"]))
                # A signed delivery this SDK cannot run while an older one stays
                # in force: the organization published a newer version (2.7).
                pub = int((resp.get("resource") or {}).get("version") or 0)
                if self.accepted and pub > int(self.accepted["version"]) and pub > self._stale_warned:
                    self._stale_warned = pub
                    self._log(stale_line(int(self.accepted["version"]), pub))
            if res["status"] != "accepted" and self.accepted:
                self.status = "accepted" if res["status"] == "none" else res["status"]
            return res["status"]

    def state_report(self, instance_id: str, route: str, route_source: str, sdk_lang: str, sdk_version: str) -> Dict[str, Any]:
        """The body of POST /v1/sdk/policy/state (orgcontract.SDKPolicyStateReport)."""
        rep = {
            "family": "admission.input", "instance_id": instance_id, "route": route, "route_source": route_source,
            "applied_version": self.version, "status": self.status if route == IN_SDK else "none",
            "capabilities": list(self.advertised), "sdk_lang": sdk_lang, "sdk_version": sdk_version,
        }
        if self.accepted:
            rep["applied_digest"] = self.accepted["digest"]
        if self.reject_code:
            rep["reject_code"] = self.reject_code
        if self.missing:
            rep["missing_capabilities"] = list(self.missing)
        return rep


# --- lease client (2.3) ---------------------------------------------------------------

LEASE_EXPIRED_REASON = "the app's token budget could not be confirmed with the organization (lease expired)"
CAP_EXHAUSTED_REASON = "the app's token budget is used up for this period; raise the cap on the organization's Limits page or wait for the next window"


class LeaseClient:
    """Holds token-cap slices from ``POST /v1/sdk/lease``. ``check()`` says
    where a request goes: ``("local", "", "")``, ``("org", "", "")`` (a strict
    cap: the org check applies it), ``("deny", reason, "")`` or
    ``("allow", "", "lease_unconfirmed")``. ``record(tokens)`` draws."""

    def __init__(self, post: Callable[[Dict[str, Any]], Optional[Dict[str, Any]]], instance_id: str, clock: Callable[[], float] = time.time) -> None:
        self._post = post
        self.instance_id = instance_id
        self._clock = clock
        self._lock = threading.Lock()
        self.leases: List[Dict[str, Any]] = []
        self.strict: List[Dict[str, Any]] = []
        self.refused: List[Dict[str, Any]] = []
        self.skew_ms = 2000
        self.renew_ms = 10000
        self._renewed_at = 0.0
        # confirmed: the org answered an acquire. Until it has (the lease
        # route absent on an older org server, a 503 lease_unavailable, the
        # network), every request goes to the org check, so the app's caps
        # are never decided without the org (contract 2.3); an acquire is
        # retried at most once per renew interval.
        self.confirmed = False
        self._tried_at: Optional[float] = None

    @staticmethod
    def _ts(s: str) -> float:
        from datetime import datetime

        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()

    def _apply(self, resp: Mapping[str, Any]) -> None:
        self.leases = [dict(x) for x in resp.get("leases") or []]
        self.strict = list(resp.get("strict_caps") or [])
        self.refused = list(resp.get("refused") or [])
        self.skew_ms = int(resp.get("skew_ms") or self.skew_ms)
        self.renew_ms = int(resp.get("renew_every_ms") or self.renew_ms)
        self._renewed_at = self._clock()
        self.confirmed = True

    def acquire(self) -> bool:
        self._tried_at = self._clock()
        resp = self._post({"op": "acquire", "instance_id": self.instance_id})
        if resp is None:
            self.confirmed = False
            return False
        with self._lock:
            self._apply(resp)
        return True

    def renew(self) -> bool:
        with self._lock:
            spent = [{"lease_id": x["lease_id"], "spent_tokens": int(x.get("spent_tokens") or 0)} for x in self.leases]
        resp = self._post({"op": "renew", "instance_id": self.instance_id, "leases": spent})
        if resp is None:
            return False
        with self._lock:
            self._apply(resp)
        return True

    def release(self) -> None:
        with self._lock:
            spent = [{"lease_id": x["lease_id"], "spent_tokens": int(x.get("spent_tokens") or 0)} for x in self.leases]
            self.leases = []
        if spent:
            self._post({"op": "release", "instance_id": self.instance_id, "leases": spent})

    def _deadline(self, lease: Mapping[str, Any]) -> float:
        return self._ts(str(lease["expires_at"])) - self.skew_ms / 1000.0

    def check(self) -> Tuple[str, str, str]:
        now = self._clock()
        if not self.confirmed:
            if self._tried_at is None or now - self._tried_at >= self.renew_ms / 1000.0:
                self.acquire()
            if not self.confirmed:
                return ("org", "", "")
        if self.leases and now - self._renewed_at >= self.renew_ms / 1000.0:
            self.renew()
        with self._lock:
            if self.strict or any(r.get("code") == "holders_full" for r in self.refused):
                return ("org", "", "")
            for r in self.refused:
                if r.get("code") == "cap_exhausted":
                    return ("deny", CAP_EXHAUSTED_REASON, "")
            expired = [x for x in self.leases if now >= self._deadline(x)]
        if expired and not self.renew():
            hard = any((x.get("enforcement") or "hard") == "hard" for x in expired)
            return ("deny", LEASE_EXPIRED_REASON, "") if hard else ("allow", "", "lease_unconfirmed")
        with self._lock:
            if any(int(x.get("spent_tokens") or 0) >= int(x.get("slice_tokens") or 0) for x in self.leases):
                exhausted = True
            else:
                exhausted = False
        if exhausted:
            self.release()
            self.acquire()
            return self.check() if self.leases or self.strict or self.refused or not self.confirmed else ("local", "", "")
        return ("local", "", "")

    def record(self, tokens: int) -> None:
        with self._lock:
            for x in self.leases:
                x["spent_tokens"] = int(x.get("spent_tokens") or 0) + max(0, int(tokens))
