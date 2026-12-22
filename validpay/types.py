from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional


@dataclass(frozen=True)
class CreateIntentResult:
    """Result of creating an intent.

    Attributes:
        retrieval_id: The ``vp_*`` identifier assigned by the API.
        key: The base64-encoded AES-256 key used to encrypt the payload.
            The caller is responsible for delivering this key out-of-band
            to whoever needs to verify the intent — it is never sent to
            the ValidPay API.
    """

    retrieval_id: str
    key: str
    # The one-time anti-fake code the KeyHalve rail issues when the document
    # is sealed. The verify URL must carry it (``m=``) or the document does
    # not open; it is never issued again. ``None`` only on a rail that
    # predates anti-fake codes.
    qr_mac: Optional[str] = None

    def verify_url(
        self,
        base_url: str = "https://verify.keyhalve.com",
        *,
        tenant: Optional[str] = None,
        require_qr_mac: bool = False,
    ) -> str:
        """The URL the QR encodes: ``<base>/verify/<id>[?t=<tenant>][&m=<qr_mac>]#key=<key>``
        (with no tenant the code comes first, as ?m=).

        ``require_qr_mac``: when true, a missing ``qr_mac`` raises ``qr_mac_required`` instead of building a link the document cannot be opened with.
        """
        from .pdf import build_verify_url

        return build_verify_url(
            self.retrieval_id,
            self.key,
            base_url=base_url,
            qr_mac=self.qr_mac,
            tenant=tenant,
            require_qr_mac=require_qr_mac,
        )


@dataclass(frozen=True)
class VerifyIntentResult:
    """Result of verifying (retrieving + decrypting) an intent.

    Attributes:
        intent_id: The ``vp_*`` identifier echoed by the API.
        payload: The decrypted payload, as parsed JSON (typically a dict);
            for a file seal, the original file's bytes (see file_content_type).
        issuer: Display name of the issuer that registered the intent.
        issuer_verified: Whether the issuer's identity has been verified
            by ValidPay.
        registered_at: ISO-8601 timestamp of when the intent was created.
        status: Lifecycle status (e.g. ``"active"``, ``"revoked"``).
        integrity_verified: ``True`` if the server returned a commitment
            hash and it matched the recomputed hash of the decrypted
            plaintext (Hybrid Commitment Scheme). ``False`` for legacy
            intents created before the scheme was deployed — those still
            decrypt successfully, they just haven't been integrity-checked.
            A mismatch raises ``ValidPayError("integrity_failure")``
            instead of returning a result.
    """

    intent_id: str
    payload: Any
    issuer: str
    issuer_verified: bool
    registered_at: str
    status: str
    integrity_verified: bool
    # Validity window. All None for intents with no
    # validity window. ``time_lock_status`` is "valid", "not_yet_valid", or
    # "expired" when a window exists.
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    time_lock_status: Optional[str] = None
    # Platform delegation (Fork B). ``verification_level`` is the issuer's graded
    # trust rung: "none" < "delegated" < "domain" < "business". ``delegated_by``
    # is set when this was sealed on behalf of, via a platform — a dict
    # ``{"platform": str, "platform_level": "domain"|"business"}`` — else None.
    verification_level: Optional[str] = None
    delegated_by: Optional[dict] = None
    # A file seal (create_file_intent, or a dashboard seal): ``payload`` is
    # the original file's bytes and this is its MIME type; None otherwise.
    file_content_type: Optional[str] = None
