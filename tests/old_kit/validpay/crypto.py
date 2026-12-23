"""AES-256-GCM encryption matching the ValidPay wire format.

Wire format (base64-encoded): ``iv (12 bytes) || authTag (16 bytes) || ciphertext``.

This format is identical to the Node.js SDK so blobs are interoperable in
both directions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ._timelock import parse_iso
from .errors import ValidPayError

_KEY_BYTES = 32
_IV_BYTES = 12
_TAG_BYTES = 16


def generate_key() -> str:
    """Generate a fresh AES-256 key as a base64 string (32 random bytes)."""
    return base64.b64encode(os.urandom(_KEY_BYTES)).decode("ascii")


def split_key(key: str) -> tuple[str, str]:
    """Split an AES-256 key into two shares using XOR (2-of-2 Shamir equivalent).

    Returns ``(share_a, share_b)`` where ``share_a XOR share_b == key`` and
    each share alone reveals zero information about the key (one-time-pad
    secure). For a 2-of-2 threshold this is mathematically equivalent to
    Shamir's polynomial scheme; no external library is needed.

    Args:
        key: Base64-encoded 32-byte AES key.

    Returns:
        Tuple ``(share_a, share_b)``, both as base64 strings.
    """
    key_bytes = _decode_key(key)
    share_a_bytes = os.urandom(_KEY_BYTES)
    share_b_bytes = bytes(a ^ b for a, b in zip(key_bytes, share_a_bytes))
    return (
        base64.b64encode(share_a_bytes).decode("ascii"),
        base64.b64encode(share_b_bytes).decode("ascii"),
    )


def combine_key_shares(share_a: str, share_b: str) -> str:
    """Reconstruct an AES-256 key from two XOR shares.

    Args:
        share_a: Base64-encoded 32-byte share (typically from the QR code).
        share_b: Base64-encoded 32-byte share (typically from the API).

    Returns:
        The reconstructed key, base64-encoded.
    """
    try:
        a_bytes = base64.b64decode(share_a, validate=True)
        b_bytes = base64.b64decode(share_b, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValidPayError("invalid_key", "Key shares are not valid base64") from exc
    if len(a_bytes) != _KEY_BYTES or len(b_bytes) != _KEY_BYTES:
        raise ValidPayError(
            "invalid_key",
            f"Key shares must each be {_KEY_BYTES} bytes",
        )
    key_bytes = bytes(a ^ b for a, b in zip(a_bytes, b_bytes))
    return base64.b64encode(key_bytes).decode("ascii")


def split_key_pieces(key: str, piece_count: int) -> list[str]:
    """Split an AES-256 key for End-Cell (n-of-n XOR): ``[share_a, piece_1, …]``.

    ``share_a`` is the QR key; the pieces go to the server-side holders. The key
    is recovered as ``share_a XOR piece_1 XOR … XOR piece_n``. Byte-identical to the
    other ValidPay SDKs and the verifier so a sealed intent reconstructs anywhere.
    """
    if piece_count < 1:
        raise ValidPayError("invalid_argument", "piece_count must be >= 1")
    key_bytes = _decode_key(key)
    share_a = os.urandom(_KEY_BYTES)
    remainder = bytearray(a ^ b for a, b in zip(key_bytes, share_a))  # = K ⊕ ShareA
    pieces: list[bytes] = []
    for _ in range(piece_count - 1):
        piece = os.urandom(_KEY_BYTES)
        for i in range(_KEY_BYTES):
            remainder[i] ^= piece[i]
        pieces.append(piece)
    pieces.append(bytes(remainder))  # last piece absorbs the remainder
    return [base64.b64encode(share_a).decode("ascii")] + [
        base64.b64encode(p).decode("ascii") for p in pieces
    ]


def combine_key_pieces(share_a: str, pieces: list[str]) -> str:
    """Reconstruct an AES-256 key from ShareA + every server-side piece (XOR)."""
    if not pieces:
        raise ValidPayError("invalid_argument", "need at least one piece")
    combined = bytearray(_decode_key(share_a))
    for piece_b64 in pieces:
        piece = _decode_key(piece_b64)
        for i in range(_KEY_BYTES):
            combined[i] ^= piece[i]
    return base64.b64encode(bytes(combined)).decode("ascii")


def compute_commitment_hash(ciphertext_b64: str) -> str:
    """SHA-256 commitment hash over the *ciphertext* blob (commitment v2).

    Pass the base64 ValidPay wire blob returned by :func:`encrypt` — NOT the
    plaintext. Hashing the ciphertext lets the server publish the commitment
    on the public verify endpoint without creating a confirmation oracle:
    SHA-256(plaintext) over a low-entropy structured document (a check, an
    SSN card) can be brute-forced offline to recover contents without the
    key, which would let anyone holding the stored copy read it (Prompt 097
    C-1). The commitment still proves the server hasn't swapped the blob
    between issuance and verification — the verifier recomputes
    SHA-256(ciphertext) and compares.
    """
    return hashlib.sha256(ciphertext_b64.encode("utf-8")).hexdigest()


def _decode_key(key: str) -> bytes:
    try:
        buf = base64.b64decode(key, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValidPayError("invalid_key", "Key is not valid base64") from exc
    if len(buf) != _KEY_BYTES:
        raise ValidPayError(
            "invalid_key",
            f"Key must decode to {_KEY_BYTES} bytes (got {len(buf)})",
        )
    return buf


def encrypt_bytes(plaintext: bytes, key: str, aad: str | None = None) -> str:
    """Encrypt raw ``plaintext`` bytes with the given base64 AES-256 key.

    Returns a base64 string in the ValidPay wire format::

        base64(iv[12] || authTag[16] || ciphertext)

    Use this for file mode (PDF/image/DOCX bytes); :func:`encrypt` is the
    UTF-8 string convenience wrapper for structured payloads. ``aad`` (Prompt
    097 M-5) is optional Associated Authenticated Data — when supplied, the
    same string MUST be passed to :func:`decrypt` or the GCM tag check fails.
    """
    key_bytes = _decode_key(key)
    iv = os.urandom(_IV_BYTES)
    aesgcm = AESGCM(key_bytes)
    aad_bytes = aad.encode("utf-8") if aad else None
    # cryptography's AESGCM.encrypt returns ``ciphertext || authTag``.
    # Rearrange to match the ValidPay/Node wire format: iv || authTag || ciphertext.
    ct_with_tag = aesgcm.encrypt(iv, plaintext, aad_bytes)
    auth_tag = ct_with_tag[-_TAG_BYTES:]
    ciphertext = ct_with_tag[:-_TAG_BYTES]
    return base64.b64encode(iv + auth_tag + ciphertext).decode("ascii")


def encrypt(plaintext: str, key: str, aad: str | None = None) -> str:
    """Encrypt ``plaintext`` (UTF-8) with the given base64 AES-256 key.

    Returns a base64 string in the ValidPay wire format::

        base64(iv[12] || authTag[16] || ciphertext)

    ``aad`` (Prompt 097 M-5) is optional Associated Authenticated Data — when
    supplied, the same string MUST be passed to :func:`decrypt` or the GCM tag
    check fails. Use :func:`build_aad` to bind document metadata.
    """
    return encrypt_bytes(plaintext.encode("utf-8"), key, aad)


def decrypt_bytes(blob: str, key: str, aad: str | None = None) -> bytes:
    """Decrypt a ValidPay-format base64 blob and return the raw plaintext bytes.

    Use this for file mode (the original is binary); :func:`decrypt` is the
    UTF-8 string wrapper. ``aad`` must match the value passed to
    :func:`encrypt_bytes` / :func:`encrypt` (Prompt 097 M-5); a mismatch (e.g.
    a server that altered the bound metadata) raises ``decryption_failed``.
    """
    key_bytes = _decode_key(key)

    try:
        buf = base64.b64decode(blob, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValidPayError("invalid_blob", "Blob is not valid base64") from exc

    if len(buf) < _IV_BYTES + _TAG_BYTES + 1:
        raise ValidPayError(
            "invalid_blob",
            f"Blob too short: expected at least {_IV_BYTES + _TAG_BYTES + 1} bytes",
        )

    iv = buf[:_IV_BYTES]
    auth_tag = buf[_IV_BYTES:_IV_BYTES + _TAG_BYTES]
    ciphertext = buf[_IV_BYTES + _TAG_BYTES:]

    aesgcm = AESGCM(key_bytes)
    aad_bytes = aad.encode("utf-8") if aad else None
    try:
        return aesgcm.decrypt(iv, ciphertext + auth_tag, aad_bytes)
    except InvalidTag:
        pass
    # A document sealed on the ValidPay dashboard is stored as
    # iv || ciphertext || tag (WebCrypto's order); the website's verifier
    # tries both orders, and so does this kit. This kit keeps WRITING
    # iv || tag || ciphertext, which every kit reads.
    try:
        return aesgcm.decrypt(iv, buf[_IV_BYTES:], aad_bytes)
    except InvalidTag as exc:
        raise ValidPayError(
            "decryption_failed",
            "Decryption failed — wrong key, tampered blob, or altered bound metadata",
        ) from exc


def decrypt(blob: str, key: str, aad: str | None = None) -> str:
    """Decrypt a ValidPay-format base64 blob and return the plaintext (UTF-8).

    ``aad`` must match the value passed to :func:`encrypt` (Prompt 097 M-5);
    a mismatch (e.g. a server that altered the bound metadata) raises
    ``decryption_failed``.
    """
    return decrypt_bytes(blob, key, aad).decode("utf-8")


def require_whole_text(name: str, text: str) -> None:
    """Half of a character (a lone surrogate) is no text: the API would keep another
    sign in its place."""
    try:
        str(text).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidPayError(
            "invalid_argument",
            f"{name} holds half of a character (a lone surrogate): it must be whole text",
        ) from exc


def build_aad(
    document_type: str,
    valid_from: str | None = None,
    valid_until: str | None = None,
) -> str:
    """Canonical AAD for AES-GCM metadata binding (Prompt 097 M-5).

    Binds ``document_type`` and the validity window so a compromised
    server cannot silently alter them (e.g. change "invoice" to "other"). The
    output MUST be byte-identical across every SDK and the website verifier,
    so:

      - keys are emitted in a fixed order (document_type, valid_from, valid_until);
      - JSON is compact (no spaces), and a letter outside ASCII is written as
        itself, not as ``\\uXXXX`` — matches JS ``JSON.stringify``;
      - timestamps are normalized to **epoch milliseconds** rather than raw
        ISO strings. The server reformats timestamps (``2026-08-01T00:00:00Z``
        becomes ``...:00.000Z``), so binding the raw string would break
        verification of legitimate time-locked documents. Epoch ms parse
        identically on both sides regardless of ISO formatting.
    """
    # (With half of a character in it no kit could open the document any more.)
    require_whole_text("document_type", document_type)
    payload = {
        "document_type": document_type,
        "valid_from": _epoch_ms(valid_from),
        "valid_until": _epoch_ms(valid_until),
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _epoch_ms(iso: str | None) -> int | None:
    """Whole milliseconds, cut as JavaScript's ``Date.parse`` cuts them. (As a
    float the product falls just under the whole number for some dates.)"""
    if not iso:
        return None
    return (parse_iso(iso).astimezone(timezone.utc) - _EPOCH) // timedelta(milliseconds=1)


def aad_before_2_0(
    document_type: str,
    valid_from: str | None = None,
    valid_until: str | None = None,
) -> str:
    """What this kit bound up to 1.6.0, to open what was sealed with it. It binds
    the same three values, but writes a letter outside ASCII as ``\\uXXXX``, and
    some dates in 2038 and 2039 one millisecond low."""

    def epoch_ms(iso: str | None) -> int | None:
        return int(parse_iso(iso).timestamp() * 1000) if iso else None

    payload = {
        "document_type": document_type,
        "valid_from": epoch_ms(valid_from),
        "valid_until": epoch_ms(valid_until),
    }
    return json.dumps(payload, separators=(",", ":"))


def encrypt_fields(payload: dict, generate_key_fn=None) -> tuple[dict, dict]:
    """Encrypt each field in payload separately (per-field encryption of documents sealed before 2026-07-22).

    Args:
        payload: Dict of field_name → value (values will be JSON-serialized).
        generate_key_fn: Optional key generator (for testing). Defaults to generate_key.

    Returns:
        (encrypted_fields, field_keys) where:
        - encrypted_fields: { field_name: base64_ciphertext }
        - field_keys: { field_name: base64_key }
    """
    if generate_key_fn is None:
        generate_key_fn = generate_key
    encrypted_fields: dict = {}
    field_keys: dict = {}
    for name, value in payload.items():
        key = generate_key_fn()
        plaintext = json.dumps(value) if not isinstance(value, str) else value
        encrypted_fields[name] = encrypt(plaintext, key)
        field_keys[name] = key
    return encrypted_fields, field_keys


def build_key_map(field_keys: dict, disclosure_policy: dict) -> dict:
    """Build the field key map from field keys and a disclosure policy.

    Args:
        field_keys: { field_name: base64_key } — all field keys.
        disclosure_policy: { role_name: [field_name, ...] } — which role sees which fields.

    Returns:
        { role_name: { field_name: base64_key } } — each role gets only its
        authorized keys. A "full" role is always added with every key.
    """
    key_map: dict = {}
    for role, fields in disclosure_policy.items():
        role_keys: dict = {}
        for field in fields:
            if field in field_keys:
                role_keys[field] = field_keys[field]
        key_map[role] = role_keys
    # "full" role always gets all keys — the issuer view.
    key_map["full"] = dict(field_keys)
    return key_map


def decrypt_fields(encrypted_fields: dict, field_keys: dict) -> dict:
    """Decrypt only fields the caller has keys for; other fields become "[REDACTED]".

    Args:
        encrypted_fields: { field_name: base64_ciphertext }
        field_keys: { field_name: base64_key } — keys for the fields this role can access.

    Returns:
        { field_name: decrypted_value_or_REDACTED }.
    """
    result: dict = {}
    for name, ciphertext in encrypted_fields.items():
        if name in field_keys:
            plaintext = decrypt(ciphertext, field_keys[name])
            try:
                result[name] = json.loads(plaintext)
            except (json.JSONDecodeError, ValueError):
                result[name] = plaintext
        else:
            result[name] = "[REDACTED]"
    return result
