from __future__ import annotations

import json
import warnings
from typing import Any, Dict, Iterable, List, Mapping, Optional
from urllib.parse import quote

import requests

from ._timelock import compute_time_lock_status as _compute_time_lock_status
from ._timelock import to_api_time as _to_api_time
from ._timelock import validate_time_lock as _validate_time_lock
from .crypto import (
    aad_before_2_0,
    build_aad,
    build_key_map,
    combine_key_shares,
    compute_commitment_hash,
    decrypt,
    decrypt_bytes,
    decrypt_fields,
    encrypt,
    encrypt_bytes,
    encrypt_fields,
    generate_key,
    split_key as split_key_fn,
    split_key_pieces,
    combine_key_pieces,
)
from .crypto import require_whole_text as _require_whole_text
from .errors import ValidPayError
from .pdf import _from_base64url
from .rail import QR_MAC_RE as _QR_MAC_RE
from .rail import (
    fetch_rail_piece,
    KEYHALVE_RAIL_BASE_URL,
    KEYHALVE_RAIL_PUBLIC_KEY_SPKI_B64,
)
from .types import CreateIntentResult, VerifyIntentResult

_HOLDER_KEYHALVE = "keyhalve"

DEFAULT_BASE_URL = "https://api.validpay.com"
DEFAULT_TIMEOUT = 30.0


def _verify_commitment(data: Mapping[str, Any]) -> bool:
    """Version-aware commitment check (Prompt 097 C-1).

    v2 commitments are SHA-256(ciphertext): recompute over the received
    ``encrypted_payload`` and compare. v1 (legacy SHA-256(plaintext)) is a
    confirmation-oracle risk and is intentionally skipped — those documents
    expire naturally. Returns whether integrity was confirmed; raises on a
    v2 mismatch (the ciphertext was swapped after issuance).
    """
    commitment_hash = data.get("commitment_hash")
    version = data.get("commitment_version", 1)
    if not commitment_hash or not isinstance(version, int) or version < 2:
        return False
    if compute_commitment_hash(data["encrypted_payload"]) != commitment_hash:
        raise ValidPayError(
            "integrity_failure",
            "INTEGRITY VERIFICATION FAILED — the ciphertext does not match the "
            "commitment hash recorded at issuance. This document may have been "
            "tampered with.",
        )
    return True


def _open(data: Mapping[str, Any], key: str) -> bytes:
    """Decrypt a document. From encryption version 2 on, its metadata is bound
    into the encryption (Prompt 097 M-5): it is rebuilt from what the server
    returned, so a server that altered document_type or the validity window
    fails the GCM tag check."""
    blob, version = data["encrypted_payload"], data.get("encryption_version")
    if not isinstance(version, int) or version < 2:
        return decrypt_bytes(blob, key)
    bound = (data.get("document_type", ""), data.get("valid_from"), data.get("valid_until"))
    try:
        return decrypt_bytes(blob, key, build_aad(*bound))
    except ValidPayError:
        pass  # sealed by this kit before 2.0.0, or not to be opened
    return decrypt_bytes(blob, key, aad_before_2_0(*bound))


class ValidPayClient:
    """Client for the ValidPay API.

    The client encrypts payloads on your machine before they leave the
    process — only the encrypted blob is sent to the ValidPay API. The
    decryption key is returned to you in :attr:`CreateIntentResult.key`
    and must be delivered out-of-band to whoever will verify the intent.
    """

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        session: Optional[requests.Session] = None,
        rail_base_url: str = KEYHALVE_RAIL_BASE_URL,
        rail_public_key_spki: str = KEYHALVE_RAIL_PUBLIC_KEY_SPKI_B64,
    ) -> None:
        if not api_key:
            raise ValidPayError("invalid_config", "api_key is required")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._session = session if session is not None else requests.Session()
        self._rail_base_url = rail_base_url
        self._rail_public_key_spki = rail_public_key_spki

    def create_intent(
        self,
        document_type: str,
        payload: Any,
        *,
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        on_behalf_of: Optional[Dict[str, str]] = None,
        split_key: Optional[bool] = None,
    ) -> CreateIntentResult:
        """Encrypt ``payload`` locally and seal it with the ValidPay API.

        Since 2.0.0 this seals with **End-Cell**, the 3-of-3 key split: the
        AES-256 key is split into three mandatory XOR pieces. ShareA is
        returned as ``key`` (it goes in the QR), one piece goes to the KeyHalve
        rail and one to the ValidPay platform. No single party can unseal it
        alone. The result also carries ``qr_mac``, the document's one-time
        anti-fake code: put it in the verify URL (``result.verify_url()`` does
        this), or the document will not open.

        Args:
            document_type: A short string naming the document kind
                (``"invoice"``, ``"certificate_of_insurance"``, ...).
            payload: Any JSON-serializable object, ``json.dumps``-ed and
                AES-256-GCM encrypted before it leaves your machine.
            valid_from: Optional ISO-8601 start of the validity window.
            valid_until: Optional ISO-8601 end of the validity window.
            on_behalf_of: Optional ``{"ref": ..., "name": ...}`` when a
                platform seals for one of its customers.
            split_key: Retired. Passing it raises ``ValidPayError("retired")``:
                the API seals only with End-Cell since 2026-07-22.
        """
        if split_key is not None:
            raise ValidPayError(
                "retired",
                "split_key is retired: the API seals only with End-Cell (3-of-3) since "
                "2026-07-22 and refuses the old single-key and two-share seals. "
                "Call create_intent() without split_key.",
            )
        return self.create_end_cell_intent(
            document_type,
            payload,
            valid_from=valid_from,
            valid_until=valid_until,
            on_behalf_of=on_behalf_of,
        )

    def create_end_cell_intent(
        self,
        document_type: str,
        payload: Any,
        *,
        holders: Optional[List[str]] = None,
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        on_behalf_of: Optional[Dict[str, str]] = None,
    ) -> CreateIntentResult:
        """Seal a JSON payload with End-Cell (the 3-of-3 key split).

        ShareA is returned as ``key`` (it goes in the QR); one mandatory piece
        per holder (default: the KeyHalve rail and the platform) goes to the
        server. ``qr_mac`` is the one-time anti-fake code the rail issues at
        this moment only: keep it and put it in the verify URL.
        """
        return self._seal_end_cell(
            document_type,
            json.dumps(payload).encode("utf-8"),
            holders=holders,
            valid_from=valid_from,
            valid_until=valid_until,
            on_behalf_of=on_behalf_of,
            extra_body={},
        )

    def _seal_end_cell(
        self,
        document_type: str,
        plaintext: bytes,
        *,
        holders: Optional[List[str]],
        valid_from: Optional[str],
        valid_until: Optional[str],
        on_behalf_of: Optional[Dict[str, str]],
        extra_body: Dict[str, Any],
    ) -> CreateIntentResult:
        if not document_type:
            raise ValidPayError("invalid_argument", "document_type is required")
        # (Two of a platform's customers could become one.)
        for field, text in (on_behalf_of or {}).items():
            _require_whole_text(f"on_behalf_of[{field!r}]", text)
        # Second reader on the kits: the API accepts only ...Z times; the
        # same converted value is bound into the encryption below.
        valid_from = _to_api_time(valid_from)
        valid_until = _to_api_time(valid_until)
        _validate_time_lock(valid_from, valid_until)

        holders = holders or ["keyhalve", "platform"]
        if len(set(holders)) != len(holders):
            raise ValidPayError("invalid_argument", "holders must be unique")
        if holders.count(_HOLDER_KEYHALVE) != 1 or not any(h != _HOLDER_KEYHALVE for h in holders):
            raise ValidPayError(
                "invalid_argument",
                'end_cell requires exactly one "keyhalve" rail share and >= 1 platform share',
            )

        full_key = generate_key()
        parts = split_key_pieces(full_key, len(holders))  # [share_a, piece_1, ...]
        share_a = parts[0]
        pieces = [{"holder": h, "piece": parts[i + 1]} for i, h in enumerate(holders)]

        # M-5: bind document_type + validity window as AAD.
        aad = build_aad(document_type, valid_from, valid_until)
        encrypted_payload = encrypt_bytes(plaintext, full_key, aad)
        body: Dict[str, Any] = {
            "document_type": document_type,
            "encrypted_payload": encrypted_payload,
            # Commitment v2: over the ciphertext, not the plaintext (C-1).
            "commitment_hash": compute_commitment_hash(encrypted_payload),
            "encryption_version": 2,
            "end_cell": True,
            "pieces": pieces,
            **extra_body,
        }
        if valid_from is not None:
            body["valid_from"] = valid_from
        if valid_until is not None:
            body["valid_until"] = valid_until
        if on_behalf_of is not None:
            body["on_behalf_of"] = on_behalf_of

        data = self._request("POST", "/v1/intent", body=body, auth=True)
        retrieval_id = data.get("retrieval_id") if isinstance(data, dict) else None
        if not retrieval_id:
            raise ValidPayError("invalid_response", "API response missing retrieval_id", details=data)
        # The anti-fake code is issued ONCE, here; the document does not open
        # without it, so it must reach the caller.
        qr_mac = data.get("qr_mac") if isinstance(data, dict) else None
        # Second reader on the kits: an End-Cell 201 without the code would
        # give a verify URL with no ?m=, which stops opening once the rail
        # requires the code. Fail loudly instead of returning that result.
        if not isinstance(qr_mac, str) or not _QR_MAC_RE.match(qr_mac):
            raise ValidPayError(
                "qr_mac_missing",
                f"The API sealed {retrieval_id} but returned no anti-fake code (qr_mac), so no "
                "verify URL can be built for it. Revoke it (revoke_intent) and seal again; if "
                "this repeats, contact ValidPay support.",
                details={"retrieval_id": retrieval_id},
            )
        return CreateIntentResult(retrieval_id=retrieval_id, key=share_a, qr_mac=qr_mac)

    def create_file_intent(
        self,
        document_type: str,
        file: bytes,
        *,
        file_name: Optional[str] = None,
        file_content_type: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_until: Optional[str] = None,
        on_behalf_of: Optional[Dict[str, str]] = None,
        split_key: Optional[bool] = None,
    ) -> CreateIntentResult:
        """Seal a whole file (PDF, image, DOCX, ...) with End-Cell.

        The raw bytes are encrypted locally, so a verifier gets back exactly
        the original file and can compare it. Same result as
        :meth:`create_intent`: ``key`` (ShareA, for the QR) and ``qr_mac``.

        Args:
            document_type: Short document-kind string.
            file: Raw file bytes. Encrypted locally; never sent in the clear.
            file_name: Original filename, kept for the issuer's records (not
                shown on the public verify page).
            file_content_type: MIME type, returned on verify so downloads get
                the right extension.
            valid_from / valid_until: Optional ISO-8601 validity window.
            on_behalf_of: Optional platform delegation.
            split_key: Retired; passing it raises ``ValidPayError("retired")``.
        """
        if split_key is not None:
            raise ValidPayError(
                "retired",
                "split_key is retired: the API seals only with End-Cell (3-of-3) since "
                "2026-07-22. Call create_file_intent() without split_key.",
            )
        if not isinstance(file, (bytes, bytearray)):
            raise ValidPayError("invalid_argument", "file must be bytes")
        if len(file) == 0:
            raise ValidPayError("invalid_argument", "file is empty")
        extra: Dict[str, Any] = {"file_size_bytes": len(file)}
        if file_name is not None:
            extra["file_name"] = file_name
        if file_content_type is not None:
            extra["file_content_type"] = file_content_type
        return self._seal_end_cell(
            document_type,
            bytes(file),
            holders=None,
            valid_from=valid_from,
            valid_until=valid_until,
            on_behalf_of=on_behalf_of,
            extra_body=extra,
        )

    def create_intent_batch(
        self,
        intents: Iterable[Mapping[str, Any]],
    ) -> List[CreateIntentResult]:
        """Retired. The batch route answers 410 since the one-rail cut-over
        (2026-07-22). Call :meth:`create_intent` once per document."""
        raise ValidPayError(
            "retired",
            "create_intent_batch() is retired: the API's batch route was closed on "
            "2026-07-22 (it could not seal with End-Cell). Call create_intent() once per document.",
        )

    def _fetch_fragment_b(self, retrieval_id: str) -> str:
        """Fetch Share B of an old two-share document from the public fragment endpoint."""
        fragment_data = self._request(
            "GET",
            f"/v1/intent/{quote(retrieval_id, safe='')}/fragment",
            auth=False,
        )
        if isinstance(fragment_data, dict) and fragment_data.get("error"):
            raise ValidPayError(
                str(fragment_data.get("error")),
                f"Fragment retrieval failed: {fragment_data.get('error')}",
                details=fragment_data,
            )
        share_b = (
            fragment_data.get("fragment_b")
            if isinstance(fragment_data, dict)
            else None
        )
        if not share_b:
            raise ValidPayError(
                "missing_fragment",
                "Server did not return key fragment",
                details=fragment_data,
            )
        return share_b

    def _fetch_pieces(self, retrieval_id: str) -> List[str]:
        """Fetch the End-Cell PLATFORM share(s) from the API /fragment endpoint.

        The rail share is NOT here — it is fetched separately from the KeyHalve rail.
        """
        data = self._request(
            "GET",
            f"/v1/intent/{quote(retrieval_id, safe='')}/fragment",
            auth=False,
        )
        if isinstance(data, dict) and data.get("error"):
            raise ValidPayError(
                str(data.get("error")),
                f"Fragment retrieval failed: {data.get('error')}",
                details=data,
            )
        pieces = data.get("pieces") if isinstance(data, dict) else None
        if not isinstance(pieces, dict) or not pieces:
            raise ValidPayError("missing_fragment", "Server did not return End-Cell pieces", details=data)
        order = data.get("holders") or list(pieces.keys())
        result = [pieces[h] for h in order if pieces.get(h)]
        if len(result) != len(order):
            raise ValidPayError("missing_fragment", "An End-Cell piece was missing", details=data)
        return result

    def verify_intent(
        self,
        retrieval_id: str,
        key: str,
        *,
        qr_mac: Optional[str] = None,
    ) -> VerifyIntentResult:
        """Fetch an intent by id and decrypt its payload with ``key``.

        This endpoint is public (no API key required), so a verifier never
        needs to be a ValidPay customer to confirm an intent's contents.

        Args:
            retrieval_id: The ``vp_*`` id.
            key: ShareA from the QR, in standard base64 or the base64url form
                a verify link carries (both are accepted since 2.0.0).
            qr_mac: The verify URL's ``?m=`` anti-fake code. Documents sealed
                with one do not open without it. ``parse_verify_url()`` gives
                all three values from a scanned URL.
        """
        if not retrieval_id:
            raise ValidPayError("invalid_argument", "retrieval_id is required")
        if not key:
            raise ValidPayError("invalid_argument", "key is required")
        if qr_mac is not None and not _QR_MAC_RE.match(qr_mac):
            raise ValidPayError(
                "invalid_argument",
                "qr_mac must be the verify URL's `?m=` value (8-16 characters of A-Z a-z 0-9 _ -)",
            )
        # A verify link carries the key as base64url; accept it as given.
        key = _from_base64url(key)

        data = self._request(
            "GET",
            f"/v1/intent/{quote(retrieval_id, safe='')}",
            auth=False,
        )

        if not isinstance(data, dict):
            raise ValidPayError(
                "invalid_response",
                "API response missing intent body",
                details=data,
            )

        # Revocation. Revoked intents return status="revoked"
        # with encrypted_payload=null — refuse to decrypt anything and surface
        # the revocation context to the caller.
        if data.get("status") == "revoked" or not data.get("encrypted_payload"):
            if data.get("status") == "revoked":
                msg = f"Intent {retrieval_id} has been revoked"
                if data.get("revocation_reason"):
                    msg = f"{msg}: {data['revocation_reason']}"
            else:
                msg = f"Intent {retrieval_id} has been revoked — no payload available"
            raise ValidPayError(
                "intent_revoked",
                msg,
                details={
                    "intent_id": data.get("intent_id"),
                    "status": data.get("status"),
                    "revoked_at": data.get("revoked_at"),
                    "revocation_reason": data.get("revocation_reason"),
                },
            )

        # Per-field documents (sealed before 2026-07-22). Per-field encryption uses a
        # different envelope shape; verify_intent can't decrypt it.
        if data.get("selective_disclosure"):
            raise ValidPayError(
                "selective_disclosure_required",
                "This intent uses selective field disclosure. "
                "Use verify_selective_intent(retrieval_id, key, role) instead of verify_intent().",
            )

        # Old two-share documents (sealed before 2026-07-22): until then two-share was the
        # default issue path, so the key the caller holds is Share A —
        # fetch Share B from the fragment endpoint and XOR-combine, so
        # create_intent -> verify_intent round-trips keep working.
        if data.get("end_cell"):
            # Custody separation: platform share(s) from the API + the rail share from
            # the independent KeyHalve rail (signature-verified vs the pinned key),
            # XOR-combined with ShareA. Fails closed if either is missing.
            platform_pieces = self._fetch_pieces(retrieval_id)
            # The anti-fake code goes to the rail (documents sealed with one
            # do not open without it), and the commitment over the ciphertext
            # received is checked against the rail's content binding.
            rail_piece = fetch_rail_piece(
                self._session,
                self._rail_base_url,
                self._rail_public_key_spki,
                retrieval_id,
                self._timeout,
                expected_commitment_hex=compute_commitment_hash(data["encrypted_payload"]),
                qr_mac=qr_mac,
                # The API's own answer: this document's rail piece was deposited
                # content-bound, so the rail must answer with sig_v 2.
                require_binding=data.get("rail_binding") is True,
            )
            key = combine_key_pieces(key, [*platform_pieces, rail_piece])
        elif data.get("split_key"):
            key = combine_key_shares(key, self._fetch_fragment_b(retrieval_id))

        # Commitment check over the ciphertext (C-1) — proves the server
        # hasn't swapped the blob. Done before decryption since it no longer
        # needs the plaintext. Legacy v1 intents skip this check.
        integrity_verified = _verify_commitment(data)

        decrypted_bytes = _open(data, key)

        # Second reader on the kits (item 4): a file seal (create_file_intent,
        # or the dashboard) carries file metadata; its payload is the original
        # file's bytes, returned as they are (a PDF is not UTF-8 or JSON).
        is_file = data.get("file_content_type") is not None or data.get("file_size_bytes") is not None
        if is_file:
            payload: Any = decrypted_bytes
        else:
            try:
                payload = json.loads(decrypted_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValidPayError(
                    "invalid_payload",
                    "Decrypted payload is not valid JSON",
                ) from exc

        valid_from_str = data.get("valid_from")
        valid_until_str = data.get("valid_until")
        time_lock_status = _compute_time_lock_status(valid_from_str, valid_until_str)

        return VerifyIntentResult(
            intent_id=data.get("intent_id", ""),
            payload=payload,
            issuer=data.get("issuer", ""),
            issuer_verified=bool(data.get("issuer_verified", False)),
            registered_at=data.get("registered_at", ""),
            status=data.get("status", ""),
            integrity_verified=integrity_verified,
            verification_level=data.get("verification_level"),
            delegated_by=data.get("delegated_by"),
            valid_from=valid_from_str,
            valid_until=valid_until_str,
            time_lock_status=time_lock_status,
            file_content_type=data.get("file_content_type") if is_file else None,
        )

    def create_split_key_intent(self, *args: Any, **kwargs: Any) -> CreateIntentResult:
        """Retired. Two-share seals are refused by the API since 2026-07-22.
        Call :meth:`create_intent` (End-Cell). Old two-share documents still
        verify with :meth:`verify_intent`."""
        raise ValidPayError(
            "retired",
            "create_split_key_intent() is retired: the API refuses two-share seals since "
            "2026-07-22. Call create_intent(), which seals with End-Cell (3-of-3).",
        )

    def verify_split_key_intent(
        self,
        retrieval_id: str,
        share_a: str,
    ) -> VerifyIntentResult:
        """Verify an old two-share document by combining Share A with the API's Share B.

        Steps: fetch the intent → reject if revoked → fetch Share B from the
        fragment endpoint → XOR-combine to reconstruct the full key → decrypt
        → run the commitment-hash integrity check → return the parsed payload.
        The reconstructed key exists only inside this method's local scope.

        Args:
            retrieval_id: The ``vp_*`` identifier.
            share_a: Base64-encoded Share A (the share embedded in the QR code).
        """
        if not retrieval_id:
            raise ValidPayError("invalid_argument", "retrieval_id is required")
        if not share_a:
            raise ValidPayError("invalid_argument", "share_a is required")

        data = self._request(
            "GET",
            f"/v1/intent/{quote(retrieval_id, safe='')}",
            auth=False,
        )
        if not isinstance(data, dict):
            raise ValidPayError(
                "invalid_response",
                "API response missing intent body",
                details=data,
            )

        if data.get("status") == "revoked" or not data.get("encrypted_payload"):
            msg = f"Intent {retrieval_id} has been revoked"
            if data.get("revocation_reason"):
                msg = f"{msg}: {data['revocation_reason']}"
            raise ValidPayError(
                "intent_revoked",
                msg,
                details={
                    "intent_id": data.get("intent_id"),
                    "status": data.get("status"),
                    "revoked_at": data.get("revoked_at"),
                    "revocation_reason": data.get("revocation_reason"),
                },
            )

        share_b = self._fetch_fragment_b(retrieval_id)

        # Commitment check over the ciphertext (C-1); legacy v1 skips.
        integrity_verified = _verify_commitment(data)

        full_key = combine_key_shares(share_a, share_b)
        decrypted = _open(data, full_key).decode("utf-8")

        try:
            payload = json.loads(decrypted)
        except json.JSONDecodeError as exc:
            raise ValidPayError(
                "invalid_payload",
                "Decrypted payload is not valid JSON",
            ) from exc

        valid_from_str = data.get("valid_from")
        valid_until_str = data.get("valid_until")
        time_lock_status = _compute_time_lock_status(valid_from_str, valid_until_str)

        return VerifyIntentResult(
            intent_id=data.get("intent_id", ""),
            payload=payload,
            issuer=data.get("issuer", ""),
            issuer_verified=bool(data.get("issuer_verified", False)),
            registered_at=data.get("registered_at", ""),
            status=data.get("status", ""),
            integrity_verified=integrity_verified,
            verification_level=data.get("verification_level"),
            delegated_by=data.get("delegated_by"),
            valid_from=valid_from_str,
            valid_until=valid_until_str,
            time_lock_status=time_lock_status,
        )

    def create_selective_intent(self, *args: Any, **kwargs: Any) -> CreateIntentResult:
        """Retired. Per-field (selective disclosure) seals cannot be made with
        End-Cell, the only seal the API accepts since 2026-07-22. Old ones
        still verify with :meth:`verify_selective_intent`."""
        raise ValidPayError(
            "retired",
            "create_selective_intent() is retired: the API accepts only End-Cell seals since "
            "2026-07-22, and per-field seals are not one. Seal the document with create_intent().",
        )

    def verify_selective_intent(
        self,
        retrieval_id: str,
        key: str,
        role: str = "full",
    ) -> VerifyIntentResult:
        """Verify a selective-disclosure intent, decrypting only fields for the given role.

        Args:
            retrieval_id: The vp_* identifier.
            key: The master key (or Share A for old two-share documents) from the QR code.
            role: The verifier's role. "full" decrypts everything. Other roles see
                only their authorized fields; unauthorized fields are "[REDACTED]".

        Returns:
            VerifyIntentResult with the (possibly partial) payload.
        """
        if not retrieval_id:
            raise ValidPayError("invalid_argument", "retrieval_id is required")
        if not key:
            raise ValidPayError("invalid_argument", "key is required")

        data = self._request(
            "GET",
            f"/v1/intent/{quote(retrieval_id, safe='')}",
            auth=False,
        )
        if not isinstance(data, dict):
            raise ValidPayError(
                "invalid_response",
                "API response missing intent body",
                details=data,
            )

        if data.get("status") == "revoked" or not data.get("encrypted_payload"):
            msg = f"Intent {retrieval_id} has been revoked"
            if data.get("revocation_reason"):
                msg = f"{msg}: {data['revocation_reason']}"
            raise ValidPayError(
                "intent_revoked",
                msg,
                details={
                    "intent_id": data.get("intent_id"),
                    "status": data.get("status"),
                    "revoked_at": data.get("revoked_at"),
                    "revocation_reason": data.get("revocation_reason"),
                },
            )

        master_key = key
        if data.get("split_key"):
            fragment_data = self._request(
                "GET",
                f"/v1/intent/{quote(retrieval_id, safe='')}/fragment",
                auth=False,
            )
            if isinstance(fragment_data, dict) and fragment_data.get("error"):
                raise ValidPayError(
                    str(fragment_data["error"]),
                    f"Fragment retrieval failed: {fragment_data['error']}",
                    details=fragment_data,
                )
            share_b = (
                fragment_data.get("fragment_b")
                if isinstance(fragment_data, dict)
                else None
            )
            if not share_b:
                raise ValidPayError(
                    "missing_fragment",
                    "Server did not return key fragment",
                    details=fragment_data,
                )
            master_key = combine_key_shares(key, share_b)

        encrypted_key_map = data.get("encrypted_key_map")
        if not encrypted_key_map:
            raise ValidPayError(
                "invalid_response",
                "Selective disclosure intent missing encrypted_key_map",
            )

        key_map_json = decrypt(encrypted_key_map, master_key)
        try:
            key_map = json.loads(key_map_json)
        except json.JSONDecodeError as exc:
            raise ValidPayError(
                "invalid_payload",
                "Decrypted key map is not valid JSON",
            ) from exc

        if role not in key_map:
            available = ", ".join(sorted(key_map.keys()))
            raise ValidPayError(
                "invalid_role",
                f"Role '{role}' is not defined in this document's disclosure policy. "
                f"Available roles: {available}",
            )
        field_keys = key_map[role]

        try:
            encrypted_fields = json.loads(data["encrypted_payload"])
        except json.JSONDecodeError as exc:
            raise ValidPayError(
                "invalid_payload",
                "Encrypted payload is not a valid JSON envelope",
            ) from exc

        payload = decrypt_fields(encrypted_fields, field_keys)

        # Commitment over the ciphertext envelope (C-1) — role-independent
        # now, since it no longer requires decrypting the full payload.
        # Legacy v1 intents skip this check.
        integrity_verified = _verify_commitment(data)

        valid_from_str = data.get("valid_from")
        valid_until_str = data.get("valid_until")
        time_lock_status = _compute_time_lock_status(valid_from_str, valid_until_str)

        return VerifyIntentResult(
            intent_id=data.get("intent_id", ""),
            payload=payload,
            issuer=data.get("issuer", ""),
            issuer_verified=bool(data.get("issuer_verified", False)),
            registered_at=data.get("registered_at", ""),
            status=data.get("status", ""),
            integrity_verified=integrity_verified,
            verification_level=data.get("verification_level"),
            delegated_by=data.get("delegated_by"),
            valid_from=valid_from_str,
            valid_until=valid_until_str,
            time_lock_status=time_lock_status,
        )

    def create_bound_intent(
        self,
        document_type: str,
        payload: dict,
        binding_zone_image: bytes,
        *,
        binding_threshold: int = 10,
        split_key: bool = False,
        selective_disclosure: bool = False,
        disclosure_policy: Optional[dict] = None,
    ) -> CreateIntentResult:
        """Seal a payload together with a picture-hash of a zone of the paper.

        Computes a perceptual hash of the binding zone image and adds it to
        the payload as ``_binding_hash`` (with ``_binding_threshold``), then
        seals it with :meth:`create_intent` (End-Cell). A verifier compares a
        new photo of the same zone with :meth:`verify_binding`. This helps a
        person compare the paper with the sealed record; it does not prove the
        paper itself is genuine.

        ``split_key`` and ``selective_disclosure`` are retired (the API seals
        only with End-Cell since 2026-07-22); passing either raises
        ``ValidPayError("retired")``.
        """
        from .binding import compute_binding_hash

        if split_key or selective_disclosure or disclosure_policy:
            raise ValidPayError(
                "retired",
                "create_bound_intent(split_key=..., selective_disclosure=...) is retired: the API "
                "seals only with End-Cell since 2026-07-22. Call it without those options.",
            )
        if not document_type:
            raise ValidPayError("invalid_argument", "document_type is required")
        if not payload or not isinstance(payload, dict):
            raise ValidPayError("invalid_argument", "payload must be a non-empty dict")
        if not binding_zone_image:
            raise ValidPayError("invalid_argument", "binding_zone_image is required")

        bound_payload = dict(payload)
        bound_payload["_binding_hash"] = compute_binding_hash(binding_zone_image)
        bound_payload["_binding_threshold"] = binding_threshold
        return self.create_intent(document_type=document_type, payload=bound_payload)

    @staticmethod
    def verify_binding(
        payload: dict,
        binding_zone_image: bytes,
    ) -> "BindingComparisonResult":
        """Compare a freshly captured binding zone image against the stored hash.

        Call this AFTER ``verify_intent`` / ``verify_split_key_intent`` /
        ``verify_selective_intent`` has returned the decrypted payload.

        Args:
            payload: The decrypted payload dict (must contain ``_binding_hash``).
            binding_zone_image: Raw bytes of the freshly captured binding zone.

        Returns:
            BindingComparisonResult with match status and Hamming distance.

        Raises:
            ValidPayError: If the payload doesn't contain binding metadata.
        """
        from .binding import compute_binding_hash, compare_binding_hashes

        stored_hash = payload.get("_binding_hash")
        if not stored_hash:
            raise ValidPayError(
                "no_binding",
                "This intent does not contain physical medium binding data. "
                "The _binding_hash field is missing from the payload.",
            )

        threshold = payload.get("_binding_threshold", 10)
        if not isinstance(threshold, int):
            threshold = int(threshold)

        current_hash = compute_binding_hash(binding_zone_image)

        return compare_binding_hashes(
            stored_hash,
            current_hash,
            threshold=threshold,
        )

    def revoke_intent(
        self,
        retrieval_id: str,
        *,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Revoke a previously issued intent (e.g., stop-payment).

        Only the issuer who created the intent can revoke it. Once revoked,
        verifiers will see ``status='revoked'`` and the encrypted payload
        will no longer be returned by the API.

        Args:
            retrieval_id: The ``vp_*`` identifier of the intent to revoke.
            reason: Optional human-readable reason (max 500 chars).

        Returns:
            A dict with ``intent_id``, ``status``, and ``revoked_at``.
        """
        if not retrieval_id:
            raise ValidPayError("invalid_argument", "retrieval_id is required")

        data = self._request(
            "PATCH",
            f"/v1/intent/{quote(retrieval_id, safe='')}/revoke",
            body={"reason": reason} if reason else {},
            auth=True,
        )
        return data if isinstance(data, dict) else {}

    def reinstate_intent(
        self,
        retrieval_id: str,
        *,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Reinstate a previously revoked intent.

        Only the issuer who created the intent can reinstate it.

        Args:
            retrieval_id: The ``vp_*`` identifier of the intent to reinstate.
            reason: Optional human-readable reason (max 500 chars).

        Returns:
            A dict with ``intent_id`` and ``status``.
        """
        if not retrieval_id:
            raise ValidPayError("invalid_argument", "retrieval_id is required")

        data = self._request(
            "PATCH",
            f"/v1/intent/{quote(retrieval_id, safe='')}/reinstate",
            body={"reason": reason} if reason else {},
            auth=True,
        )
        return data if isinstance(data, dict) else {}

    def get_revocation_history(self, retrieval_id: str) -> List[Dict[str, Any]]:
        """Fetch the revocation audit trail for an intent.

        Only the issuer who created the intent can view this. Each event has
        ``id``, ``action`` (``"revoked"`` or ``"reinstated"``), ``reason``,
        and ``performed_at``. Newest first.
        """
        if not retrieval_id:
            raise ValidPayError("invalid_argument", "retrieval_id is required")

        data = self._request(
            "GET",
            f"/v1/intent/{quote(retrieval_id, safe='')}/revocations",
            auth=True,
        )
        if isinstance(data, dict):
            events = data.get("events")
            if isinstance(events, list):
                return events
        return []

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: Optional[Any] = None,
        auth: bool,
    ) -> Any:
        url = f"{self._base_url}{path}"
        headers = {"Accept": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self._api_key}"
        if body is not None:
            headers["Content-Type"] = "application/json"

        try:
            response = self._session.request(
                method,
                url,
                headers=headers,
                data=json.dumps(body) if body is not None else None,
                timeout=self._timeout,
            )
        except requests.RequestException as exc:
            raise ValidPayError("network_error", f"Request to {url} failed") from exc

        text = response.text
        parsed: Any = None
        if text:
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None

        if not response.ok:
            err_body = parsed if parsed is not None else text
            code = "http_error"
            api_message = ""
            if isinstance(err_body, dict):
                err_code = err_body.get("error")
                if isinstance(err_code, str):
                    code = err_code
                # The API's own sentence says what to do (get verified,
                # confirm the e-mail, update the payment method, wait).
                msg = err_body.get("message")
                if isinstance(msg, str):
                    api_message = msg.strip()
            retry_after = (
                _retry_after_seconds(getattr(response, "headers", None), err_body)
                if response.status_code == 429
                else None
            )
            message = f"ValidPay API {method} {path} failed: {response.status_code}"
            if code != "http_error":
                message += f" {code}"
            if api_message:
                message += f" - {api_message}"
            elif retry_after is not None:
                message += f" - try again in {retry_after}s"
            raise ValidPayError(
                code,
                message,
                status=response.status_code,
                details=err_body,
                retry_after=retry_after,
            )

        return parsed


def _retry_after_seconds(headers: Any, body: Any) -> Optional[int]:
    """Seconds to wait from a 429: the ``Retry-After`` header (seconds or an
    HTTP date), else the body's ``retry_after_seconds``; ``None`` when neither
    is readable."""
    raw = None
    if headers is not None:
        try:
            raw = headers.get("Retry-After") or headers.get("retry-after")
        except Exception:  # pragma: no cover - a header object without .get
            raw = None
    if isinstance(raw, str) and raw.strip():
        raw = raw.strip()
        if raw.isdigit():
            return int(raw)
        try:
            from email.utils import parsedate_to_datetime
            import datetime as _dt

            when = parsedate_to_datetime(raw)
            if when is not None:
                if when.tzinfo is None:
                    when = when.replace(tzinfo=_dt.timezone.utc)
                delta = (when - _dt.datetime.now(_dt.timezone.utc)).total_seconds()
                return max(0, int(-(-delta // 1)))
        except (TypeError, ValueError):
            pass
    if isinstance(body, dict):
        s = body.get("retry_after_seconds")
        if isinstance(s, (int, float)) and not isinstance(s, bool) and s >= 0:
            return int(-(-s // 1))
    return None
