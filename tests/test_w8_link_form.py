"""W8 (Dec 22): one link form behind ``tenant``, and a refusal behind
``require_qr_mac``; both off by default, so today's output is unchanged.

- Default (no tenant): today's link, byte for byte:
    https://verify.keyhalve.com/verify/<id>?m=<code>#key=<key>
- tenant "validpay": the API's own form (ValidPay-API src/services/endCell.ts):
    https://verify.keyhalve.com/verify/<id>?t=validpay&m=<code>#key=<key>
Both carry the same id, code and key, so both verify with this kit's verifier.
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
from typing import Any, List

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from validpay import (
    CreateIntentResult,
    QrPlacement,
    ValidPayClient,
    ValidPayError,
    build_verify_url,
    compute_commitment_hash,
    parse_verify_url,
)
from validpay.crypto import build_aad, encrypt, generate_key, split_key_pieces

MAC = "AbCd12-_"
TODAY = "https://verify.keyhalve.com/verify/vp_x?m=AbCd12-_#key=ab-_cd"
API_FORM = "https://verify.keyhalve.com/verify/vp_x?t=validpay&m=AbCd12-_#key=ab-_cd"


# --- the link form ------------------------------------------------------------

def test_the_default_output_is_todays_link_byte_for_byte():
    assert build_verify_url("vp_x", "ab+/cd==", qr_mac=MAC) == TODAY
    assert build_verify_url("vp_x", "ab+/cd==") == "https://verify.keyhalve.com/verify/vp_x#key=ab-_cd"
    r = CreateIntentResult(retrieval_id="vp_x", key="ab+/cd==", qr_mac=MAC)
    assert r.verify_url() == TODAY


def test_tenant_validpay_writes_the_apis_own_form():
    assert build_verify_url("vp_x", "ab+/cd==", qr_mac=MAC, tenant="validpay") == API_FORM
    r = CreateIntentResult(retrieval_id="vp_x", key="ab+/cd==", qr_mac=MAC)
    assert r.verify_url(tenant="validpay") == API_FORM


def test_an_empty_tenant_is_refused():
    with pytest.raises(ValidPayError) as exc:
        build_verify_url("vp_x", "a", tenant="")
    assert exc.value.code == "invalid_argument"


@pytest.mark.parametrize("link", [TODAY, API_FORM])
def test_both_forms_parse_to_the_same_three_values(link):
    p = parse_verify_url(link)
    assert (p.retrieval_id, p.key, p.qr_mac) == ("vp_x", "ab+/cd==", MAC)


def test_the_apis_link_with_a_twelve_character_id_parses():
    p = parse_verify_url("https://verify.keyhalve.com/verify/vp_abcdefghijkl?t=validpay&m=AbCd12-_#key=xyz")
    assert (p.retrieval_id, p.qr_mac) == ("vp_abcdefghijkl", MAC)


# --- both forms verify with this kit's verifier ---------------------------------

class _Resp:
    def __init__(self, status: int, body: Any):
        self.status_code = status
        self.ok = 200 <= status < 300
        self.text = json.dumps(body) if body is not None else ""
        self._body = body

    def json(self):
        return self._body


class _Session:
    """The API answers in order; the rail answers only for the issued code."""

    def __init__(self, api: List[_Resp], rail_ok: _Resp):
        self.api = list(api)
        self.rail_ok = rail_ok

    def request(self, method, url, headers=None, data=None, timeout=None):
        return self.api.pop(0)

    def get(self, url, headers=None, timeout=None):
        if url.endswith(f"/v1/piece/vp_v?m={MAC}"):
            return self.rail_ok
        return _Resp(403, {"error": "mac_invalid" if "?m=" in url else "mac_required"})


def _document():
    priv = Ed25519PrivateKey.generate()
    spki = base64.b64encode(priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode()
    full = generate_key()
    share_a, platform_piece, rail_piece = split_key_pieces(full, 2)
    blob = encrypt(json.dumps({"total": 42}), full, build_aad("invoice"))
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
        "document_type": "invoice",
    }
    pieces = {"intent_id": "vp_v", "holders": ["platform"], "pieces": {"platform": platform_piece}}
    rail = {
        "holder": "keyhalve",
        "piece": rail_piece,
        "sig": base64.b64encode(priv.sign(f"keyhalve-rail.v1\nvp_v\nkeyhalve\n{rail_piece}".encode())).decode(),
    }
    session = _Session([_Resp(200, api_body), _Resp(200, pieces)], _Resp(200, rail))
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session, rail_public_key_spki=spki)
    return share_a, client


@pytest.mark.parametrize("tenant", [None, "validpay"])
def test_a_link_of_either_form_verifies(tenant):
    share_a, client = _document()
    p = parse_verify_url(build_verify_url("vp_v", share_a, qr_mac=MAC, tenant=tenant))
    r = client.verify_intent(p.retrieval_id, p.key, qr_mac=p.qr_mac)
    assert r.payload == {"total": 42}


def test_a_link_that_lost_its_code_does_not_verify():
    share_a, client = _document()
    p = parse_verify_url(build_verify_url("vp_v", share_a, tenant="validpay"))
    with pytest.raises(ValidPayError) as exc:
        client.verify_intent(p.retrieval_id, p.key, qr_mac=p.qr_mac)
    assert exc.value.code == "qr_mac_required"


# --- require_qr_mac (off by default) ---------------------------------------------

def test_by_default_a_link_without_the_code_is_still_built_as_today():
    assert build_verify_url("vp_x", "ab+/cd==") == "https://verify.keyhalve.com/verify/vp_x#key=ab-_cd"
    assert CreateIntentResult(retrieval_id="vp_x", key="ab+/cd==").verify_url() == (
        "https://verify.keyhalve.com/verify/vp_x#key=ab-_cd"
    )


def test_require_qr_mac_refuses_a_link_without_the_code():
    with pytest.raises(ValidPayError) as exc:
        build_verify_url("vp_x", "ab+/cd==", require_qr_mac=True)
    assert exc.value.code == "qr_mac_required"
    with pytest.raises(ValidPayError) as exc2:
        CreateIntentResult(retrieval_id="vp_x", key="ab+/cd==").verify_url(require_qr_mac=True)
    assert exc2.value.code == "qr_mac_required"


def test_require_qr_mac_with_the_code_changes_nothing():
    assert build_verify_url("vp_x", "ab+/cd==", qr_mac=MAC, require_qr_mac=True) == TODAY


# --- embed_qr passes both options on ---------------------------------------------

_HAS_PDF = all(importlib.util.find_spec(m) is not None for m in ("qrcode", "pypdf", "reportlab"))


def _blank_pdf() -> bytes:
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(612, 792))
    c.showPage()
    c.save()
    return buf.getvalue()


@pytest.mark.skipif(not _HAS_PDF, reason="needs the [pdf] extras")
@pytest.mark.parametrize("tenant,expected", [(None, f"/verify/vp_q?m={MAC}#key="), ("validpay", f"/verify/vp_q?t=validpay&m={MAC}#key=")])
def test_embed_qr_stamps_the_chosen_form(monkeypatch, tenant, expected):
    import qrcode

    seen: List[str] = []
    real_add = qrcode.QRCode.add_data
    monkeypatch.setattr(qrcode.QRCode, "add_data", lambda self, data, *a, **k: (seen.append(data), real_add(self, data, *a, **k))[1])
    embed = __import__("validpay").embed_qr
    embed(_blank_pdf(), "vp_q", "a" * 44, QrPlacement(x=36, y=36, width=90), qr_mac=MAC, tenant=tenant)
    assert seen and expected in seen[0]


@pytest.mark.skipif(not _HAS_PDF, reason="needs the [pdf] extras")
def test_embed_qr_with_require_qr_mac_refuses_a_qr_without_the_code():
    embed = __import__("validpay").embed_qr
    with pytest.raises(ValidPayError) as exc:
        embed(_blank_pdf(), "vp_q", "a" * 44, QrPlacement(x=36, y=36, width=90), require_qr_mac=True)
    assert exc.value.code == "qr_mac_required"
