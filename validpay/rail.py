"""KeyHalve rail client (verify side).

Fetches the rail share ``B_keyhalve`` from the independent KeyHalve rail and
verifies the rail's Ed25519 signature against a PINNED public key. Fails closed
on any doubt. The caller XOR-combines the verified rail share with the platform
share(s) (from the ValidPay API) and ShareA (the QR key).

The pinned key ships with the SDK, not fetched at runtime: a hijacked rail or
DNS path then produces a signature that fails the pinned check.

Since 2.0.0 (a port of the Node kit's rail client):
- the document's anti-fake code (``qr_mac``, the verify URL's ``?m=``) is sent
  to the rail; a document sealed with one does not open without it, and the
  rail's two refusals surface as ``qr_mac_required`` / ``qr_mac_invalid``,
  never as "rail down";
- a rail answer that carries the content binding (``sig_v`` 2: ``commitment``
  + ``commitment_sig``) has the second signature checked too, and the bound
  commitment must equal the one computed over the ciphertext received.
"""

from __future__ import annotations

import base64
import re
from typing import Optional
from urllib.parse import quote

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .errors import ValidPayError

KEYHALVE_RAIL_BASE_URL = "https://rail.keyhalve.com"
KEYHALVE_RAIL_PUBLIC_KEY_SPKI_B64 = (
    "MCowBQYDK2VwAyEAngOcqC4hL467C9RyWUh4bAQD3Fohi9zqhY+l65bul6w="
)
_HOLDER = "keyhalve"
_COMMITMENT_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
QR_MAC_RE = re.compile(r"^[A-Za-z0-9_-]{8,16}$")


def _canonical_message(intent_id: str, piece: str) -> str:
    return f"keyhalve-rail.v1\n{intent_id}\n{_HOLDER}\n{piece}"


def _canonical_message_v2(intent_id: str, piece: str, commitment: str) -> str:
    return f"keyhalve-rail.v2\n{intent_id}\n{_HOLDER}\n{piece}\n{commitment}"


def _verify(pub, sig_b64: str, message: str) -> bool:  # type: ignore[no-untyped-def]
    try:
        pub.verify(base64.b64decode(sig_b64), message.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def fetch_rail_piece(
    session: requests.Session,
    rail_base_url: str,
    pinned_spki_b64: str,
    intent_id: str,
    timeout: float,
    expected_commitment_hex: Optional[str] = None,
    qr_mac: Optional[str] = None,
    require_binding: bool = False,
) -> str:
    """Fetch + verify ``B_keyhalve``. Raises (fails closed) on any failure.

    ``require_binding``: the API says the document's rail piece was deposited
    with its content commitment (``rail_binding: true`` on the intent), so the
    rail's answer MUST carry the content-bound signature (``sig_v`` 2,
    ``commitment``, ``commitment_sig``); a v1-only or stripped answer is
    refused (``rail_binding_missing``). A stripped rail answer cannot change
    the API's own answer, so this is what makes a stripped binding detectable.
    """
    base = rail_base_url.rstrip("/")
    mac_query = f"?m={quote(qr_mac, safe='')}" if qr_mac is not None else ""
    try:
        resp = session.get(
            f"{base}/v1/piece/{quote(intent_id, safe='')}{mac_query}",
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise ValidPayError("rail_unreachable", "Could not reach the KeyHalve rail") from exc

    if resp.status_code == 404:
        raise ValidPayError("rail_not_found", "Rail share not found")
    if resp.status_code == 409:
        raise ValidPayError("rail_revoked", "Rail share revoked")
    if resp.status_code == 403:
        # Anti-fake code verdicts about the presented QR/URL: never "rail down".
        try:
            err = (resp.json() or {}).get("error")
        except ValueError:
            err = None
        if err == "mac_invalid":
            raise ValidPayError(
                "qr_mac_invalid",
                "Anti-fake code rejected: the URL's `m` code is not the one issued for this "
                "document. Treat this document as not genuine.",
            )
        if err == "mac_required":
            raise ValidPayError(
                "qr_mac_required",
                "This document needs its anti-fake code: pass the verify URL's `?m=` value as "
                "qr_mac (parse_verify_url() reads it from a scanned URL).",
            )
        raise ValidPayError("rail_error", f"Rail returned 403{f' ({err})' if err else ''}")
    if not resp.ok:
        raise ValidPayError("rail_error", f"Rail returned {resp.status_code}")

    data = resp.json()
    if not isinstance(data, dict) or data.get("error"):
        raise ValidPayError("rail_error", "Rail returned an error", details=data)
    piece = data.get("piece")
    sig = data.get("sig")
    if not piece or not sig or data.get("holder") != _HOLDER:
        raise ValidPayError("rail_malformed", "Malformed rail response", details=data)

    # Absent sig_v = a piece from before the content binding. Anything other
    # than 1 or 2 fails closed.
    sig_v = data.get("sig_v", 1)
    if sig_v not in (1, 2):
        raise ValidPayError("rail_malformed", f"Unsupported rail signature version: {sig_v!r}")

    try:
        pub = load_der_public_key(base64.b64decode(pinned_spki_b64))
    except ValueError as exc:
        raise ValidPayError("rail_bad_signature", "The pinned rail key could not be read") from exc

    # `sig` ALWAYS covers the v1 (custody) payload.
    if not _verify(pub, sig, _canonical_message(intent_id, piece)):
        raise ValidPayError("rail_bad_signature", "Rail response failed signature verification")

    # Content binding (additive): if the answer claims it in ANY way, enforce
    # all of it, so a stripped or garbled binding never degrades quietly.
    claims_binding = sig_v == 2 or "commitment" in data or "commitment_sig" in data
    if require_binding and (sig_v != 2 or "commitment" not in data or "commitment_sig" not in data):
        raise ValidPayError(
            "rail_binding_missing",
            "This document was sealed with a content-bound rail piece, but the rail's answer "
            "carries no content binding. Treat this document as not genuine.",
        )
    if claims_binding:
        commitment = data.get("commitment")
        commitment_sig = data.get("commitment_sig")
        if not isinstance(commitment, str) or not _COMMITMENT_HEX_RE.match(commitment):
            raise ValidPayError(
                "rail_malformed", "Malformed rail response: content binding without a valid commitment"
            )
        if not isinstance(commitment_sig, str) or not commitment_sig:
            raise ValidPayError(
                "rail_malformed", "Malformed rail response: content binding without a commitment_sig"
            )
        if not _verify(pub, commitment_sig, _canonical_message_v2(intent_id, piece, commitment)):
            raise ValidPayError(
                "rail_commitment_mismatch",
                "Rail commitment signature failed verification: the content binding cannot be trusted",
            )
        if expected_commitment_hex is not None and commitment != expected_commitment_hex:
            raise ValidPayError(
                "rail_commitment_mismatch",
                "Rail commitment does not match the ciphertext: the rail's attestation is bound "
                "to different content",
                details={"rail_commitment": commitment, "computed_commitment": expected_commitment_hex},
            )
    return piece
