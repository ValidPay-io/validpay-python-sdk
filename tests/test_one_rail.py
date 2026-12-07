"""2.0.0: the one-rail kit (VP-052, VP-196).

- create_intent / create_file_intent seal with End-Cell and return the
  one-time anti-fake code (qr_mac); the verify URL carries it.
- verify_intent sends the code to the rail, accepts a base64url key, and
  checks the rail's content binding.
- The retired creation calls say so plainly.
"""

from __future__ import annotations

import base64
import importlib.util
import json
from typing import Any, List

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from validpay import (
    CreateIntentResult,
    ValidPayClient,
    ValidPayError,
    build_verify_url,
    combine_key_pieces,
    compute_commitment_hash,
    decrypt_bytes,
    parse_verify_url,
)
from validpay.crypto import build_aad, encrypt, generate_key, split_key_pieces
from validpay.rail import fetch_rail_piece

MAC = "AbCd12-_"


class _Resp:
    def __init__(self, status: int, body: Any):
        self.status_code = status
        self.ok = 200 <= status < 300
        self.text = json.dumps(body) if body is not None else ""
        self._body = body

    def json(self):
        return self._body


class _Session:
    """API calls go through request(); the rail through get()."""

    def __init__(self, api: List[_Resp], rail: List[_Resp] = ()):  # type: ignore[assignment]
        self.api = list(api)
        self.rail = list(rail)
        self.calls: List[dict] = []
        self.rail_urls: List[str] = []

    def request(self, method, url, headers=None, data=None, timeout=None):
        self.calls.append({"method": method, "url": url, "data": data})
        return self.api.pop(0)

    def get(self, url, headers=None, timeout=None):
        self.rail_urls.append(url)
        return self.rail.pop(0)


def _client(session, **kw) -> ValidPayClient:
    return ValidPayClient(api_key="k", base_url="https://api.example.test", session=session, **kw)


# --- sealing -------------------------------------------------------------------

def test_create_intent_returns_the_anti_fake_code_and_a_working_verify_url():
    s = _Session([_Resp(201, {"retrieval_id": "vp_one", "qr_mac": MAC})])
    r = _client(s).create_intent("invoice", {"total": 10})
    assert r.qr_mac == MAC
    url = r.verify_url()
    assert url.startswith("https://verify.keyhalve.com/verify/vp_one?m=AbCd12-_#key=")
    assert "+" not in url.split("#key=")[1] and "/" not in url.split("#key=")[1]


def test_split_key_is_retired_with_a_plain_message():
    with pytest.raises(ValidPayError) as exc:
        _client(_Session([])).create_intent("invoice", {"a": 1}, split_key=True)
    assert exc.value.code == "retired"
    assert "End-Cell" in exc.value.message


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.create_split_key_intent("check", {"a": 1}),
        lambda c: c.create_selective_intent("check", {"a": 1}, {"bank": ["a"]}),
        lambda c: c.create_intent_batch([{"document_type": "x", "payload": {}}]),
        lambda c: c.create_file_intent("contract", b"%PDF", split_key=False),
    ],
)
def test_retired_creation_calls_say_so(call):
    with pytest.raises(ValidPayError) as exc:
        call(_client(_Session([])))
    assert exc.value.code == "retired"


def test_create_file_intent_seals_the_bytes_with_end_cell():
    s = _Session([_Resp(201, {"retrieval_id": "vp_file", "qr_mac": MAC})])
    r = _client(s).create_file_intent(
        "contract", b"%PDF-1.7 hello", file_name="c.pdf", file_content_type="application/pdf"
    )
    body = json.loads(s.calls[0]["data"])
    assert body["end_cell"] is True and body["file_size_bytes"] == 14
    assert body["file_content_type"] == "application/pdf"
    key = combine_key_pieces(r.key, [p["piece"] for p in body["pieces"]])
    assert decrypt_bytes(body["encrypted_payload"], key, build_aad("contract")) == b"%PDF-1.7 hello"
    assert r.qr_mac == MAC


def test_verify_url_round_trips_through_parse():
    url = build_verify_url("vp_x", "ab+/cd==", qr_mac=MAC)
    p = parse_verify_url(url)
    assert (p.retrieval_id, p.key, p.qr_mac) == ("vp_x", "ab+/cd==", MAC)


def test_build_verify_url_refuses_a_bad_code():
    with pytest.raises(ValidPayError):
        build_verify_url("vp_x", "a", qr_mac="no spaces!")


# --- verifying -------------------------------------------------------------------

def _rail_key():
    priv = Ed25519PrivateKey.generate()
    spki = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return priv, base64.b64encode(spki).decode()


def _end_cell_document(doc_type="invoice", payload=None):
    payload = payload or {"total": 42}
    full = generate_key()
    share_a, platform_piece, rail_piece = split_key_pieces(full, 2)
    blob = encrypt(json.dumps(payload), full, build_aad(doc_type))
    api_body = {
        "intent_id": "vp_v",
        "encrypted_payload": blob,
        "issuer": "Acme",
        "issuer_verified": True,
        "registered_at": "2026-12-06T00:00:00Z",
        "status": "active",
        "end_cell": True,
        "commitment_hash": compute_commitment_hash(blob),
        "commitment_version": 2,
        "encryption_version": 2,
        "document_type": doc_type,
    }
    pieces = {"intent_id": "vp_v", "holders": ["platform"], "pieces": {"platform": platform_piece}}
    return payload, share_a, api_body, pieces, rail_piece, blob


def _signed_rail(priv, piece, commitment=None):
    body = {
        "holder": "keyhalve",
        "piece": piece,
        "sig": base64.b64encode(priv.sign(f"keyhalve-rail.v1\nvp_v\nkeyhalve\n{piece}".encode())).decode(),
    }
    if commitment is not None:
        body["sig_v"] = 2
        body["commitment"] = commitment
        body["commitment_sig"] = base64.b64encode(
            priv.sign(f"keyhalve-rail.v2\nvp_v\nkeyhalve\n{piece}\n{commitment}".encode())
        ).decode()
    return body


def test_verify_sends_the_code_accepts_a_base64url_key_and_checks_the_binding():
    priv, spki = _rail_key()
    payload, share_a, api_body, pieces, rail_piece, blob = _end_cell_document()
    s = _Session(
        [_Resp(200, api_body), _Resp(200, pieces)],
        [_Resp(200, _signed_rail(priv, rail_piece, compute_commitment_hash(blob)))],
    )
    key_from_link = share_a.replace("+", "-").replace("/", "_").rstrip("=")
    r = _client(s, rail_public_key_spki=spki).verify_intent("vp_v", key_from_link, qr_mac=MAC)
    assert r.payload == payload
    assert s.rail_urls[0].endswith(f"/v1/piece/vp_v?m={MAC}")


def test_rail_bound_to_other_content_fails_closed():
    priv, spki = _rail_key()
    _, share_a, api_body, pieces, rail_piece, _ = _end_cell_document()
    s = _Session(
        [_Resp(200, api_body), _Resp(200, pieces)],
        [_Resp(200, _signed_rail(priv, rail_piece, "0" * 64))],
    )
    with pytest.raises(ValidPayError) as exc:
        _client(s, rail_public_key_spki=spki).verify_intent("vp_v", share_a, qr_mac=MAC)
    assert exc.value.code == "rail_commitment_mismatch"


@pytest.mark.parametrize(
    "rail_error,code",
    [("mac_required", "qr_mac_required"), ("mac_invalid", "qr_mac_invalid")],
)
def test_the_rails_code_verdicts_are_named_not_rail_down(rail_error, code):
    _, spki = _rail_key()

    class S:
        def get(self, *a, **k):
            return _Resp(403, {"error": rail_error})

    with pytest.raises(ValidPayError) as exc:
        fetch_rail_piece(S(), "https://rail.test", spki, "vp_v", 5, qr_mac=None)
    assert exc.value.code == code


def test_a_garbled_binding_never_degrades_to_custody_only():
    priv, spki = _rail_key()
    body = _signed_rail(priv, "cGllY2U=")
    body["sig_v"] = 2  # claims a binding but carries none

    class S:
        def get(self, *a, **k):
            return _Resp(200, body)

    with pytest.raises(ValidPayError) as exc:
        fetch_rail_piece(S(), "https://rail.test", spki, "vp_v", 5)
    assert exc.value.code == "rail_malformed"


def test_result_type_keeps_old_two_field_construction_working():
    r = CreateIntentResult(retrieval_id="vp_a", key="k")
    assert r.qr_mac is None


@pytest.mark.skipif(
    not all(importlib.util.find_spec(m) is not None for m in ("qrcode", "reportlab", "pypdf", "PIL")),
    reason="validpay[pdf] extras not installed",
)
def test_embed_qr_puts_the_anti_fake_code_in_the_qr(monkeypatch):
    import io

    import qrcode
    from reportlab.pdfgen import canvas

    from validpay import QrPlacement, embed_qr

    seen = []
    real_add = qrcode.QRCode.add_data
    monkeypatch.setattr(qrcode.QRCode, "add_data", lambda self, data, *a, **k: (seen.append(data), real_add(self, data, *a, **k))[1])
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(612, 792))
    c.showPage()
    c.save()
    embed_qr(buf.getvalue(), "vp_q", "a" * 44, QrPlacement(x=36, y=36, width=90), qr_mac=MAC)
    assert seen and f"/verify/vp_q?m={MAC}#key=" in seen[0]
