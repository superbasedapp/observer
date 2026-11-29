"""Pre-send token counting (W2-RUN, J5): the AI gateway's pre-first-byte input
estimate (the worst case a reservation prices), ported so an app can count a
request before it sends it and check it against its UsageLimits.

``bytes4`` is the UTF-8 byte length over four, rounded down, at least 1.
``script`` weighs every code point by its Unicode script class (the table in
``_token_table``, generated from sdk/contract/ai-gateway-cases.json), sums in
text order, rounds up, at least 1; an invalid UTF-8 byte counts 1. Any other
estimator name is ``bytes4``. The answers match the gateway's exactly.

A ``str`` holding a lone surrogate (not valid Unicode text) counts 1 per
surrogate under ``script`` and is encoded with ``surrogatepass`` (three bytes
each) under ``bytes4``; bytes are counted exactly as the gateway counts them.
"""

from __future__ import annotations

import bisect
import math
from typing import Union

from ._token_table import CLASSES, RANGES

BYTES4 = "bytes4"
SCRIPT = "script"

_STARTS = [r[0] for r in RANGES]
_OTHER = len(CLASSES) - 1


def _class_of(cp: int) -> int:
    i = bisect.bisect_right(_STARTS, cp) - 1
    if i >= 0 and RANGES[i][0] <= cp <= RANGES[i][1]:
        return RANGES[i][2]
    return _OTHER


def _script(text: str) -> int:
    total = 0.0
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            total += 1  # an invalid byte (surrogateescape) or a lone surrogate
            continue
        total += CLASSES[_class_of(cp)][1]
    return max(1, math.ceil(total))


def count_tokens(text: Union[str, bytes, bytearray], estimator: str = BYTES4) -> int:
    """The input-token estimate of ``text`` (a str, or raw bytes) under
    ``estimator`` (``"bytes4"`` or ``"script"``; anything else is bytes4)."""
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        if estimator == SCRIPT:
            # surrogateescape turns each invalid byte into one lone surrogate,
            # which counts 1, the way the gateway counts an invalid byte.
            return _script(raw.decode("utf-8", "surrogateescape"))
        return max(1, len(raw) // 4)
    if not isinstance(text, str):
        raise TypeError(f"count_tokens takes str or bytes, not {type(text).__name__}")
    if estimator == SCRIPT:
        return _script(text)
    return max(1, len(text.encode("utf-8", "surrogatepass")) // 4)


def count_request_tokens(body: Union[bytes, bytearray, str], estimator: str = BYTES4) -> int:
    """``count_tokens`` over a request body, the way the gateway counts the
    body it receives (pass the exact bytes you send)."""
    return count_tokens(body, estimator)
