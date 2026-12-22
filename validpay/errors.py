from __future__ import annotations

from typing import Any, Mapping, Optional

#: Response fields that hold key material. An error never carries them
#: (second reader on the kits): ``details`` keeps every other field of the
#: response and shows these as ``"[withheld]"``.
KEY_MATERIAL_FIELDS = frozenset({
    "piece", "pieces", "fragment_b", "key_fragment_b", "sig", "commitment_sig",
    "key", "share_a", "shareA",
})


def _withhold_key_material(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "[withheld]"
    if isinstance(value, dict):
        return {
            k: ("[withheld]" if k in KEY_MATERIAL_FIELDS else _withhold_key_material(v, depth + 1))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_withhold_key_material(v, depth + 1) for v in value]
    return value


class ValidPayError(Exception):
    """Raised for all errors originating from the ValidPay SDK or API.

    Attributes:
        code: Machine-readable error code (e.g. ``"invalid_key"``,
            ``"decryption_failed"``, ``"invalid_api_key"``); for an API
            refusal, the API's own ``error`` string.
        message: Human-readable description.
        status: HTTP status code, when the error came from an API response.
        details: The error body or extra context, when available; key material
            (pieces, fragments, signatures) is always shown as "[withheld]".
        retry_after: On a 429, the seconds the API asks you to wait (its
            ``Retry-After`` header, else the body's ``retry_after_seconds``);
            otherwise ``None``. The SDK does not retry by itself.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: Optional[int] = None,
        details: Any = None,
        retry_after: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = _withhold_key_material(details)
        self.retry_after = retry_after

    def __repr__(self) -> str:
        return f"ValidPayError(code={self.code!r}, status={self.status!r}, message={self.message!r})"


class IntentExpiredError(ValidPayError):
    """The document is past its end date and the API no longer hands out its
    key piece (the API's EXPIRED_KEY_REFUSAL_ENABLED, off by default; while it
    is off an expired document still opens, with ``time_lock_status``
    ``"expired"``).

    Still a ValidPayError with ``code == "intent_expired"``. ``message`` is the
    API's own sentence ("This document expired on <date>. Ask the issuer for a
    current one."); ``expired_at`` is the end date (ISO 8601) when the API
    gives it, else ``None``.
    """

    def __init__(self, message: str, *, details: Any = None, expired_at: Optional[str] = None) -> None:
        super().__init__("intent_expired", message, details=details)
        self.expired_at = expired_at

    def __repr__(self) -> str:
        return f"IntentExpiredError(expired_at={self.expired_at!r}, message={self.message!r})"


def fragment_refusal(body: Mapping[str, Any]) -> ValidPayError:
    """The public fragment endpoint said no (``error`` set): the error to raise.
    ``intent_expired`` becomes IntentExpiredError with the API's own sentence and
    end date; every other refusal is unchanged."""
    code = str(body.get("error"))
    if code == "intent_expired":
        message = body.get("message")
        expired_at = body.get("expired_at")
        return IntentExpiredError(
            message if isinstance(message, str) and message else f"Fragment retrieval failed: {code}",
            details=body,
            expired_at=expired_at if isinstance(expired_at, str) else None,
        )
    return ValidPayError(code, f"Fragment retrieval failed: {code}", details=body)
