from __future__ import annotations

from typing import Any, Optional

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
            ``"decryption_failed"``, ``"unauthorized"``).
        message: Human-readable description.
        status: HTTP status code, when the error came from an API response.
        details: The error body or extra context, when available; key material
            (pieces, fragments, signatures) is always shown as "[withheld]".
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: Optional[int] = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = _withhold_key_material(details)

    def __repr__(self) -> str:
        return f"ValidPayError(code={self.code!r}, status={self.status!r}, message={self.message!r})"
