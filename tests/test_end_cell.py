"""End-Cell tests: crypto round-trip + rail fetch/verify (pinned key)."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from validpay.crypto import generate_key, split_key_pieces, combine_key_pieces
from validpay.errors import ValidPayError
from validpay.rail import fetch_rail_piece

INTENT = "vp_railtest"


def test_split_then_combine_reconstructs_key():
    key = generate_key()
    for holders in (1, 2, 3):
        parts = split_key_pieces(key, holders)
        assert len(parts) == holders + 1  # share_a + one piece per holder
        share_a, pieces = parts[0], parts[1:]
        assert combine_key_pieces(share_a, pieces) == key


def test_split_rejects_zero_pieces():
    with pytest.raises(ValidPayError):
        split_key_pieces(generate_key(), 0)


# --- rail verify --------------------------------------------------------------

def _make_key():
    priv = Ed25519PrivateKey.generate()
    spki = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return priv, base64.b64encode(spki).decode()


def _canonical(intent_id: str, piece: str) -> bytes:
    return f"keyhalve-rail.v1\n{intent_id}\nkeyhalve\n{piece}".encode()


class _Resp:
    def __init__(self, body, status=200):
        self._body = body
        self.status_code = status
        self.ok = 200 <= status < 300

    def json(self):
        return self._body


class _Session:
    def __init__(self, resp=None, exc=None):
        self._resp = resp
        self._exc = exc

    def get(self, *_a, **_k):
        if self._exc:
            raise self._exc
        return self._resp


PIECE = base64.b64encode(b"\x07" * 32).decode()


def _signed(priv, intent=INTENT, piece=PIECE, holder="keyhalve"):
    sig = base64.b64encode(priv.sign(_canonical(intent, piece))).decode()
    return {"holder": holder, "piece": piece, "sig": sig, "alg": "ed25519"}


def test_rail_piece_verifies_against_pinned_key():
    priv, spki = _make_key()
    sess = _Session(_Resp(_signed(priv)))
    assert fetch_rail_piece(sess, "https://rail.test", spki, INTENT, 5) == PIECE


def test_rail_tampered_signature_fails_closed():
    priv, spki = _make_key()
    body = _signed(priv)
    bad = bytearray(base64.b64decode(body["sig"]))
    bad[0] ^= 0xFF
    body["sig"] = base64.b64encode(bytes(bad)).decode()
    with pytest.raises(ValidPayError, match="signature"):
        fetch_rail_piece(_Session(_Resp(body)), "https://rail.test", spki, INTENT, 5)


def test_rail_non_pinned_key_fails_closed():
    attacker, _ = _make_key()
    _, pinned_spki = _make_key()
    with pytest.raises(ValidPayError, match="signature"):
        fetch_rail_piece(_Session(_Resp(_signed(attacker))), "https://rail.test", pinned_spki, INTENT, 5)


def test_rail_wrong_holder_rejected():
    priv, spki = _make_key()
    with pytest.raises(ValidPayError, match="(?i)malformed"):
        fetch_rail_piece(_Session(_Resp(_signed(priv, holder="platform"))), "https://rail.test", spki, INTENT, 5)


def test_rail_404_409_fail_closed():
    _, spki = _make_key()
    with pytest.raises(ValidPayError, match="not found"):
        fetch_rail_piece(_Session(_Resp({}, 404)), "https://rail.test", spki, INTENT, 5)
    with pytest.raises(ValidPayError, match="revoked"):
        fetch_rail_piece(_Session(_Resp({}, 409)), "https://rail.test", spki, INTENT, 5)


def test_an_error_never_carries_a_key_piece():
    """Second reader on the kits: a malformed rail answer is raised with its
    body as details, but the key piece and signatures are withheld."""
    priv, spki = _make_key()
    body = _signed(priv, holder="platform")
    with pytest.raises(ValidPayError) as err:
        fetch_rail_piece(_Session(_Resp(body)), "https://rail.test", spki, INTENT, 5)
    assert err.value.details["holder"] == "platform"
    assert err.value.details["piece"] == "[withheld]"
    assert err.value.details["sig"] == "[withheld]"
    assert PIECE not in repr(err.value.details)


def test_error_details_withhold_key_material_at_any_depth():
    e = ValidPayError(
        "missing_fragment", "x",
        details={"pieces": {"platform": "AAAA"}, "nested": [{"fragment_b": "BBBB", "ok": 1}], "intent_id": "vp_1"},
    )
    assert e.details == {"pieces": "[withheld]", "nested": [{"fragment_b": "[withheld]", "ok": 1}], "intent_id": "vp_1"}


# --- rail_binding (ValidPay Command, 12-07): sig_v 2 is required exactly when
# the API answers rail_binding: true for the document. ----------------------

def _signed_v2(priv, commitment, intent=INTENT, piece=PIECE):
    from validpay.rail import _canonical_message_v2

    body = _signed(priv, intent, piece)
    body["sig_v"] = 2
    body["commitment"] = commitment
    body["commitment_sig"] = base64.b64encode(priv.sign(_canonical_message_v2(intent, piece, commitment).encode())).decode()
    return body


COMMITMENT = "ab" * 32


def test_rail_binding_required_and_present_is_accepted():
    priv, spki = _make_key()
    sess = _Session(_Resp(_signed_v2(priv, COMMITMENT)))
    assert fetch_rail_piece(sess, "https://rail.test", spki, INTENT, 5, expected_commitment_hex=COMMITMENT, require_binding=True) == PIECE


def test_rail_binding_required_but_v1_only_answer_is_refused():
    priv, spki = _make_key()
    with pytest.raises(ValidPayError) as err:
        fetch_rail_piece(_Session(_Resp(_signed(priv))), "https://rail.test", spki, INTENT, 5, expected_commitment_hex=COMMITMENT, require_binding=True)
    assert err.value.code == "rail_binding_missing"


def test_rail_binding_required_but_stripped_answer_is_refused():
    priv, spki = _make_key()
    body = _signed_v2(priv, COMMITMENT)
    for k in ("commitment", "commitment_sig"):
        body.pop(k)
    with pytest.raises(ValidPayError) as err:
        fetch_rail_piece(_Session(_Resp(body)), "https://rail.test", spki, INTENT, 5, expected_commitment_hex=COMMITMENT, require_binding=True)
    assert err.value.code == "rail_binding_missing"


def test_no_rail_binding_flag_keeps_accepting_a_v1_answer():
    priv, spki = _make_key()
    assert fetch_rail_piece(_Session(_Resp(_signed(priv))), "https://rail.test", spki, INTENT, 5, expected_commitment_hex=COMMITMENT) == PIECE
