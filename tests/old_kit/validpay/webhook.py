"""Verify the signature ValidPay puts on every webhook delivery.

Each delivery carries the header::

    X-ValidPay-Signature: t=<unix-seconds>,v1=<hex HMAC-SHA256>

where the HMAC is computed with the webhook's signing secret over the
string ``"<t>.<raw request body>"``. Verify against the RAW body bytes as
received (before any JSON parsing), compare in constant time, and refuse a
timestamp more than five minutes from now (a replayed delivery). The same
rules as the Node SDK's ``verifyWebhookSignature``.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass
from typing import Optional, Union

DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
SIGNATURE_HEADER = "X-ValidPay-Signature"

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class WebhookVerifyResult:
    """``valid`` is True only for a genuine, fresh delivery. When it is False,
    ``reason`` is one of ``missing_header``, ``malformed_header``,
    ``unsupported_version``, ``bad_signature``, ``timestamp_outside_tolerance``."""

    valid: bool
    timestamp: Optional[int] = None
    reason: Optional[str] = None

    def __bool__(self) -> bool:
        return self.valid


def _parse_header(header: str) -> Optional[tuple]:
    t: Optional[int] = None
    v1: Optional[str] = None
    for part in (p.strip() for p in header.split(",")):
        eq = part.find("=")
        if eq <= 0:
            return None
        key, value = part[:eq], part[eq + 1 :]
        if key == "t":
            if not value.isdigit() or int(value) <= 0:
                return None
            t = int(value)
        elif key == "v1":
            if not _HEX64.match(value):
                return None
            v1 = value.lower()
        # Unknown keys are skipped (a later signature version may add one).
    if t is None:
        return None
    return t, v1


def verify_webhook_signature(
    header_value: Optional[str],
    raw_body: Union[bytes, str],
    secret: str,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> WebhookVerifyResult:
    """Check a webhook delivery's ``X-ValidPay-Signature`` header.

    Args:
        header_value: the header's value as received (``None`` if absent).
        raw_body: the request body exactly as received (bytes, or str decoded
            as UTF-8 from them).
        secret: the webhook's signing secret.
        tolerance_seconds: how far the signed time may be from now (default 300).
        now_seconds: the clock, for tests.

    Returns a :class:`WebhookVerifyResult`; it is truthy only when valid.
    """
    if not header_value:
        return WebhookVerifyResult(False, reason="missing_header")
    parsed = _parse_header(header_value)
    if parsed is None:
        return WebhookVerifyResult(False, reason="malformed_header")
    t, v1 = parsed
    if v1 is None:
        return WebhookVerifyResult(False, reason="unsupported_version")
    now = int(time.time()) if now_seconds is None else now_seconds
    if abs(now - t) > tolerance_seconds:
        return WebhookVerifyResult(False, reason="timestamp_outside_tolerance")
    body = raw_body if isinstance(raw_body, bytes) else raw_body.encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), str(t).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, v1):
        return WebhookVerifyResult(False, reason="bad_signature")
    return WebhookVerifyResult(True, timestamp=t)
