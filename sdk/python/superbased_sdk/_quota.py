"""``get_quota()`` and ``get_usage_ledger()``: the customer governance API
(AI gateway wave 2, lane W2-BUDSCOPE).

``get_quota(customer=...)`` or ``get_quota(end_user=...)`` returns one of your
app's customers' or end users' remaining AI gateway budget in every
configured window and unit (``usd``, ``tokens``, ``requests``);
``get_usage_ledger(...)`` pages that subject's usage ledger, newest first
(ids, times, amounts and units, no content). Both read the org's
``/v1/sdk`` API (the ``online`` destination, with the SDK key) and nothing
else: there is no machine-side equivalent.

The API is off until the organization's admin turns it on; until then both
raise ``CustomerAPIDisabledError``. An end user's id is sent to the org, which
keys it the way the gateway does; the answer never carries it back.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import _control, _http

MAX_USAGE_LEDGER_PAGE = 500


class QuotaError(Exception):
    """The customer governance API could not answer (no online destination
    or key, a transport failure, a server error)."""


class CustomerAPIDisabledError(QuotaError):
    """The organization's customer governance API is off (the default)."""


def _subject(customer: Optional[str], end_user: Optional[str]) -> Dict[str, str]:
    c = (customer or "").strip()
    u = (end_user or "").strip()
    if bool(c) == bool(u):
        raise ValueError("name exactly one of customer or end_user")
    return {"customer": c} if c else {"end_user": u}


def _get(path: str, query: Dict[str, Any]) -> Dict[str, Any]:
    online = next((s for s in _control.sides() if s.name == "online"), None)
    if online is None:
        raise QuotaError(_control.unavailable_reason())
    resp = _http.request("GET", _http.join(online.base, path, query), headers=dict(online.headers), timeout=online.timeout)
    if resp.status == 200 and isinstance(resp.body, dict):
        return resp.body
    if resp.status == 404 and resp.error_code() == "customer_api_disabled":
        raise CustomerAPIDisabledError("the customer governance API is off for this organization")
    if resp.status == 400:
        raise ValueError(resp.describe())
    raise QuotaError(resp.describe())


def get_quota(customer: Optional[str] = None, end_user: Optional[str] = None) -> Dict[str, Any]:
    """The subject's remaining AI gateway budget: ``{"subject": {...},
    "windows": [{"window", "window_value", "limits": [{"unit", "cap",
    "committed", "remaining"}], ...}]}``. Name exactly one of ``customer``
    and ``end_user`` (ValueError otherwise)."""
    return _get("/v1/sdk/quota", _subject(customer, end_user))


def get_usage_ledger(
    customer: Optional[str] = None,
    end_user: Optional[str] = None,
    *,
    cursor: str = "",
    limit: int = 0,
) -> Dict[str, Any]:
    """One page of the subject's usage ledger: ``{"entries": [...],
    "next_cursor": ...}``. Pass the page's ``next_cursor`` back for the next
    one ("" means no more). ``limit`` 0 is the server's default page,
    otherwise 1 to 500."""
    q: Dict[str, Any] = _subject(customer, end_user)
    if limit < 0 or limit > MAX_USAGE_LEDGER_PAGE:
        raise ValueError(f"limit must be 0 to {MAX_USAGE_LEDGER_PAGE}")
    if limit:
        q["limit"] = limit
    if cursor:
        q["cursor"] = cursor
    return _get("/v1/sdk/usage-ledger", q)
