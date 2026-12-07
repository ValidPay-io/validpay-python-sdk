from __future__ import annotations

import base64
import json
from typing import Any, List, Optional
from unittest.mock import patch

import pytest

from validpay import (
    CreateIntentResult,
    ValidPayClient,
    ValidPayError,
    build_aad,
    build_key_map,
    combine_key_pieces,
    combine_key_shares,
    compute_commitment_hash,
    decrypt,
    decrypt_fields,
    encrypt,
    encrypt_fields,
    generate_key,
    split_key,
)


class _FakeResponse:
    def __init__(self, status_code: int, body: Any):
        self.status_code = status_code
        self.text = json.dumps(body) if body is not None else ""
        self.ok = 200 <= status_code < 300


class _FakeSession:
    """Records every request and returns scripted responses."""

    def __init__(self, responses: List[_FakeResponse]):
        self._responses = list(responses)
        self.calls: List[dict] = []

    def request(self, method, url, headers=None, data=None, timeout=None):
        self.calls.append({
            "method": method,
            "url": url,
            "headers": dict(headers or {}),
            "data": data,
            "timeout": timeout,
        })
        if not self._responses:
            raise AssertionError("No more scripted responses")
        return self._responses.pop(0)


def _legacy_split_key_fixture(document_type, payload, valid_from=None, valid_until=None):
    """A two-share document as the API stored them before 2026-07-22, built
    by hand (the SDK no longer creates them; old ones must keep verifying).
    Returns (share_a, stored) where stored has encrypted_payload,
    key_fragment_b and commitment_hash."""
    full_key = generate_key()
    share_a, share_b = split_key(full_key)
    blob = encrypt(json.dumps(payload), full_key, build_aad(document_type, valid_from, valid_until))
    return share_a, {
        "encrypted_payload": blob,
        "key_fragment_b": share_b,
        "commitment_hash": compute_commitment_hash(blob),
    }


def test_requires_api_key():
    with pytest.raises(ValidPayError):
        ValidPayClient(api_key="")


def test_create_intent_encrypts_locally_and_never_sends_key():
    """Since 2.0.0 create_intent seals with End-Cell: the result key is
    ShareA, one piece goes to the rail holder and one to the platform, and
    neither the full key nor the plaintext ever appears on the wire. The
    one-time anti-fake code comes back as qr_mac."""
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_abc123def456", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(
        api_key="test_key",
        base_url="https://api.example.test",
        session=session,
    )

    payload = {"policy": "GL-1001", "insured": "Acme Builders"}
    result = client.create_intent(document_type="certificate_of_insurance", payload=payload)

    assert isinstance(result, CreateIntentResult)
    assert result.retrieval_id == "vp_abc123def456"
    assert result.qr_mac == "AbCd12-_"
    assert len(base64.b64decode(result.key)) == 32

    assert len(session.calls) == 1
    call = session.calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "https://api.example.test/v1/intent"
    assert call["headers"]["Authorization"] == "Bearer test_key"

    sent_body = json.loads(call["data"])
    assert sent_body["document_type"] == "certificate_of_insurance"
    assert sent_body["end_cell"] is True
    assert "split_key" not in sent_body and "key_fragment_b" not in sent_body
    holders = [p["holder"] for p in sent_body["pieces"]]
    assert holders == ["keyhalve", "platform"]

    full_call = json.dumps(call)
    assert result.key not in full_call  # ShareA never sent
    assert "GL-1001" not in full_call and "Acme Builders" not in full_call

    # ShareA XOR both pieces reconstructs the key that opens the blob.
    full_key = combine_key_pieces(result.key, [p["piece"] for p in sent_body["pieces"]])
    assert full_key not in full_call
    decrypted = json.loads(
        decrypt(sent_body["encrypted_payload"], full_key, build_aad("certificate_of_insurance"))
    )
    assert decrypted == payload


def test_create_intent_sends_on_behalf_of_for_delegation():
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_d", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(
        api_key="test_key", base_url="https://api.example.test", session=session
    )
    client.create_intent(
        document_type="lease",
        payload={"a": 1},
        on_behalf_of={"ref": "cust_42", "name": "Smith Properties"},
    )
    sent_body = json.loads(session.calls[0]["data"])
    assert sent_body["on_behalf_of"] == {"ref": "cust_42", "name": "Smith Properties"}


def test_verify_surfaces_verification_level_and_delegated_by():
    key = generate_key()
    blob = encrypt(json.dumps({"a": 1}), key)
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_d",
            "encrypted_payload": blob,
            "issuer": "Smith Properties",
            "issuer_verified": False,
            "registered_at": "2026-04-29T12:00:00.000Z",
            "status": "active",
            "document_type": "lease",
            "verification_level": "delegated",
            "delegated_by": {"platform": "Acme Platform", "platform_level": "domain"},
        }),
    ])
    client = ValidPayClient(
        api_key="test_key", base_url="https://api.example.test", session=session
    )
    result = client.verify_intent("vp_d", key)
    assert result.verification_level == "delegated"
    assert result.delegated_by == {"platform": "Acme Platform", "platform_level": "domain"}


def test_base_url_trailing_slash_is_stripped():
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_x", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(
        api_key="k",
        base_url="https://api.example.test/",
        session=session,
    )
    client.create_intent(document_type="t", payload={})
    assert session.calls[0]["url"] == "https://api.example.test/v1/intent"


def test_create_intent_raises_on_non_2xx():
    session = _FakeSession([_FakeResponse(401, {"error": "unauthorized"})])
    client = ValidPayClient(
        api_key="bad",
        base_url="https://api.example.test",
        session=session,
    )
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="t", payload={})
    assert exc.value.code == "unauthorized"
    assert exc.value.status == 401


def test_verify_intent_fetches_without_auth_and_decrypts():
    real_key = generate_key()
    blob = encrypt(json.dumps({"ssn": "111-22-3333"}), real_key)

    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_id_1",
            "encrypted_payload": blob,
            "issuer": "Acme Bank",
            "issuer_verified": True,
            "registered_at": "2026-04-29T12:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(
        api_key="unused",
        base_url="https://api.example.test",
        session=session,
    )

    result = client.verify_intent(retrieval_id="vp_id_1", key=real_key)

    assert len(session.calls) == 1
    call = session.calls[0]
    assert call["method"] == "GET"
    assert call["url"] == "https://api.example.test/v1/intent/vp_id_1"
    assert "Authorization" not in call["headers"]
    assert real_key not in json.dumps(call)

    assert result.intent_id == "vp_id_1"
    assert result.payload == {"ssn": "111-22-3333"}
    assert result.issuer == "Acme Bank"
    assert result.issuer_verified is True
    assert result.registered_at == "2026-04-29T12:00:00.000Z"
    assert result.status == "active"


def test_verify_intent_with_wrong_key_raises_decryption_failed():
    real_key = generate_key()
    wrong_key = generate_key()
    blob = encrypt(json.dumps({"a": 1}), real_key)

    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_x",
            "encrypted_payload": blob,
            "issuer": "X",
            "issuer_verified": True,
            "registered_at": "2026-04-29T12:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(
        api_key="k",
        base_url="https://api.example.test",
        session=session,
    )
    with pytest.raises(ValidPayError) as exc:
        client.verify_intent(retrieval_id="vp_x", key=wrong_key)
    assert exc.value.code == "decryption_failed"


def test_verify_intent_surfaces_404():
    session = _FakeSession([_FakeResponse(404, {"error": "not_found"})])
    client = ValidPayClient(
        api_key="k",
        base_url="https://api.example.test",
        session=session,
    )
    with pytest.raises(ValidPayError) as exc:
        client.verify_intent(retrieval_id="vp_missing", key="a" * 44)
    assert exc.value.code == "not_found"
    assert exc.value.status == 404


def test_argument_validation():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    with pytest.raises(ValidPayError):
        client.verify_intent(retrieval_id="", key="k")
    with pytest.raises(ValidPayError):
        client.verify_intent(retrieval_id="id", key="")
    with pytest.raises(ValidPayError):
        client.create_intent(document_type="", payload={})


def test_create_intent_batch_rejects_empty_and_oversized():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    with pytest.raises(ValidPayError):
        client.create_intent_batch([])
    too_many = [{"document_type": "t", "payload": {}}] * 101
    with pytest.raises(ValidPayError):
        client.create_intent_batch(too_many)


def test_create_intent_batch_rejects_malformed_items():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    with pytest.raises(ValidPayError):
        client.create_intent_batch([{"payload": {}}])  # missing document_type
    with pytest.raises(ValidPayError):
        client.create_intent_batch([{"document_type": "t"}])  # missing payload


def test_create_intent_sends_commitment_hash_over_ciphertext():
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_h", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)

    payload = {"payee": "Alice", "amount": 100}
    client.create_intent(document_type="check", payload=payload)

    sent = json.loads(session.calls[0]["data"])
    # C-1: the commitment is SHA-256 of the ciphertext blob, NOT the plaintext.
    assert sent["commitment_hash"] == compute_commitment_hash(sent["encrypted_payload"])
    assert sent["commitment_hash"] != compute_commitment_hash(json.dumps(payload))
    assert len(sent["commitment_hash"]) == 64


def test_verify_intent_with_matching_commitment_hash_sets_integrity_verified():
    real_key = generate_key()
    plaintext = json.dumps({"amount": 1500})
    blob = encrypt(plaintext, real_key)
    # C-1: commitment v2 is over the ciphertext, and the response must carry
    # commitment_version >= 2 for the verifier to enforce it.
    commitment_hash = compute_commitment_hash(blob)

    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_int_1",
            "encrypted_payload": blob,
            "commitment_hash": commitment_hash,
            "commitment_version": 2,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)

    result = client.verify_intent(retrieval_id="vp_int_1", key=real_key)
    assert result.integrity_verified is True
    assert result.payload == {"amount": 1500}


def test_verify_intent_with_mismatched_commitment_hash_raises_integrity_failure():
    real_key = generate_key()
    plaintext = json.dumps({"amount": 1500})
    blob = encrypt(plaintext, real_key)
    bad_hash = "0" * 64

    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_int_2",
            "encrypted_payload": blob,
            "commitment_hash": bad_hash,
            "commitment_version": 2,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError) as exc:
        client.verify_intent(retrieval_id="vp_int_2", key=real_key)
    assert exc.value.code == "integrity_failure"


def test_verify_intent_legacy_v1_commitment_is_skipped():
    # A v1 (or version-less) commitment over plaintext must NOT be enforced —
    # it's the confirmation-oracle risk C-1 fixes. Integrity stays False and
    # verification still succeeds so legacy QR codes keep working.
    real_key = generate_key()
    plaintext = json.dumps({"amount": 1500})
    blob = encrypt(plaintext, real_key)

    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_v1",
            "encrypted_payload": blob,
            "commitment_hash": compute_commitment_hash(plaintext),  # legacy plaintext hash
            "commitment_version": 1,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.verify_intent(retrieval_id="vp_v1", key=real_key)
    assert result.integrity_verified is False
    assert result.payload == {"amount": 1500}


def test_verify_intent_legacy_intent_without_commitment_hash_passes_with_integrity_false():
    real_key = generate_key()
    plaintext = json.dumps({"amount": 1500})
    blob = encrypt(plaintext, real_key)

    # No commitment_hash key in the response — simulates a legacy intent.
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_legacy",
            "encrypted_payload": blob,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)

    result = client.verify_intent(retrieval_id="vp_legacy", key=real_key)
    assert result.integrity_verified is False
    assert result.payload == {"amount": 1500}


def test_verify_intent_with_null_commitment_hash_passes_with_integrity_false():
    real_key = generate_key()
    plaintext = json.dumps({"a": 1})
    blob = encrypt(plaintext, real_key)

    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_null_hash",
            "encrypted_payload": blob,
            "commitment_hash": None,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.verify_intent(retrieval_id="vp_null_hash", key=real_key)
    assert result.integrity_verified is False


def test_verify_intent_revoked_raises_intent_revoked():
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_rev_1",
            "encrypted_payload": None,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "revoked",
            "revoked_at": "2026-05-02T12:00:00.000Z",
            "revocation_reason": "Stop payment requested by account holder",
            "commitment_hash": None,
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError) as exc:
        client.verify_intent(retrieval_id="vp_rev_1", key=generate_key())
    assert exc.value.code == "intent_revoked"
    assert "Stop payment" in exc.value.message
    assert exc.value.details["status"] == "revoked"
    assert exc.value.details["revoked_at"] == "2026-05-02T12:00:00.000Z"


def test_revoke_intent_sends_patch_with_reason():
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_x",
            "status": "revoked",
            "revoked_at": "2026-05-02T13:00:00.000Z",
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.revoke_intent("vp_x", reason="Account holder requested stop")
    assert result["status"] == "revoked"
    assert result["revoked_at"] == "2026-05-02T13:00:00.000Z"

    call = session.calls[0]
    assert call["method"] == "PATCH"
    assert call["url"] == "https://api.example.test/v1/intent/vp_x/revoke"
    assert call["headers"]["Authorization"] == "Bearer k"
    sent = json.loads(call["data"])
    assert sent == {"reason": "Account holder requested stop"}


def test_revoke_intent_without_reason_sends_empty_body():
    session = _FakeSession([
        _FakeResponse(200, {"intent_id": "vp_x", "status": "revoked", "revoked_at": "2026-05-02T13:00:00.000Z"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    client.revoke_intent("vp_x")
    call = session.calls[0]
    # Spec: when no reason is provided, send an empty JSON body `{}`.
    assert json.loads(call["data"]) == {}
    assert call["headers"]["Content-Type"] == "application/json"


def test_revoke_intent_validates_retrieval_id():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    with pytest.raises(ValidPayError):
        client.revoke_intent("")


def test_reinstate_intent_sends_patch():
    session = _FakeSession([
        _FakeResponse(200, {"intent_id": "vp_x", "status": "active"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.reinstate_intent("vp_x", reason="False alarm")
    assert result["status"] == "active"

    call = session.calls[0]
    assert call["method"] == "PATCH"
    assert call["url"] == "https://api.example.test/v1/intent/vp_x/reinstate"
    sent = json.loads(call["data"])
    assert sent == {"reason": "False alarm"}


def test_reinstate_intent_validates_retrieval_id():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    with pytest.raises(ValidPayError):
        client.reinstate_intent("")


def test_revoke_intent_409_raises_already_revoked():
    session = _FakeSession([_FakeResponse(409, {"error": "already_revoked"})])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError) as exc:
        client.revoke_intent("vp_x")
    assert exc.value.code == "already_revoked"
    assert exc.value.status == 409


def test_get_revocation_history_returns_events_list():
    session = _FakeSession([
        _FakeResponse(200, {
            "events": [
                {"id": "u1", "action": "reinstated", "reason": "False alarm", "performed_at": "2026-05-02T14:00:00.000Z"},
                {"id": "u2", "action": "revoked", "reason": None, "performed_at": "2026-05-02T13:00:00.000Z"},
            ]
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    events = client.get_revocation_history("vp_x")
    assert len(events) == 2
    assert events[0]["action"] == "reinstated"
    assert events[1]["action"] == "revoked"

    call = session.calls[0]
    assert call["method"] == "GET"
    assert call["url"] == "https://api.example.test/v1/intent/vp_x/revocations"
    assert call["headers"]["Authorization"] == "Bearer k"


def test_get_revocation_history_validates_retrieval_id():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    with pytest.raises(ValidPayError):
        client.get_revocation_history("")


def test_split_key_round_trip():
    """An old two-share document (made before 2026-07-22) still verifies."""
    payload = {"ssn": "555-01-0001", "name": "Bob"}
    share_a, stored = _legacy_split_key_fixture("ssn_card", payload)

    verify_session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_sk_2",
            "encrypted_payload": stored["encrypted_payload"],
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "split_key": True,
            "commitment_hash": stored["commitment_hash"],
            "commitment_version": 2,
            "encryption_version": 2,
            "document_type": "ssn_card",
        }),
        _FakeResponse(200, {"intent_id": "vp_sk_2", "fragment_b": stored["key_fragment_b"]}),
    ])
    verifier = ValidPayClient(api_key="k", base_url="https://api.example.test", session=verify_session)
    result = verifier.verify_split_key_intent(retrieval_id="vp_sk_2", share_a=share_a)

    assert result.payload == payload
    assert result.integrity_verified is True
    fragment_call = verify_session.calls[1]
    assert fragment_call["method"] == "GET"
    assert fragment_call["url"] == "https://api.example.test/v1/intent/vp_sk_2/fragment"
    assert "Authorization" not in fragment_call["headers"]


def test_verify_intent_delegates_to_split_key_flow():
    """verify_intent opens an old two-share document with ShareA."""
    payload = {"x": 1}
    share_a, stored = _legacy_split_key_fixture("check", payload)

    verify_session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_sk_3",
            "encrypted_payload": stored["encrypted_payload"],
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "split_key": True,
            "commitment_hash": stored["commitment_hash"],
            "commitment_version": 2,
            "encryption_version": 2,
            "document_type": "check",
        }),
        _FakeResponse(200, {"intent_id": "vp_sk_3", "fragment_b": stored["key_fragment_b"]}),
    ])
    verifier = ValidPayClient(api_key="k", base_url="https://api.example.test", session=verify_session)
    result = verifier.verify_intent(retrieval_id="vp_sk_3", key=share_a)
    assert result.payload == payload
    assert result.integrity_verified is True
    assert verify_session.calls[1]["url"].endswith("/v1/intent/vp_sk_3/fragment")


def test_verify_split_key_intent_revoked_raises():
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_sk_4",
            "encrypted_payload": None,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "revoked",
            "revoked_at": "2026-05-02T12:00:00.000Z",
            "revocation_reason": "Stop payment",
            "split_key": True,
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    a, _b = split_key(generate_key())
    with pytest.raises(ValidPayError) as exc:
        client.verify_split_key_intent(retrieval_id="vp_sk_4", share_a=a)
    assert exc.value.code == "intent_revoked"


def test_verify_split_key_intent_validates_arguments():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    with pytest.raises(ValidPayError):
        client.verify_split_key_intent(retrieval_id="", share_a="anything")
    with pytest.raises(ValidPayError):
        client.verify_split_key_intent(retrieval_id="vp_x", share_a="")


def test_verify_split_key_intent_missing_fragment_raises():
    real_key = generate_key()
    blob = encrypt(json.dumps({"x": 1}), real_key)
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_sk_5",
            "encrypted_payload": blob,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "split_key": True,
        }),
        _FakeResponse(200, {"error": "intent_revoked"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    a, _b = split_key(generate_key())
    with pytest.raises(ValidPayError) as exc:
        client.verify_split_key_intent(retrieval_id="vp_sk_5", share_a=a)
    assert exc.value.code == "intent_revoked"


def test_network_error_wrapped_as_validpay_error():
    import requests

    class _BoomSession:
        def request(self, *a, **kw):
            raise requests.ConnectionError("dns failure")

    client = ValidPayClient(api_key="k", session=_BoomSession())  # type: ignore[arg-type]
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="t", payload={})
    assert exc.value.code == "network_error"


def test_verify_intent_rejects_selective_disclosure():
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_sel_2",
            "encrypted_payload": json.dumps({"a": "blob"}),
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "selective_disclosure": True,
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError) as exc:
        client.verify_intent(retrieval_id="vp_sel_2", key=generate_key())
    assert exc.value.code == "selective_disclosure_required"


def _build_selective_intent_response(payload: dict, policy: dict, *, intent_id: str = "vp_sel_x", split_key_flag: bool = False):
    """Helper: produce the (master_key, server_response) for a selective intent."""
    master_key = generate_key()
    encrypted_fields, field_keys = encrypt_fields(payload)
    key_map = build_key_map(field_keys, policy)
    encrypted_key_map = encrypt(json.dumps(key_map), master_key)
    envelope = json.dumps(encrypted_fields)
    # C-1: commitment v2 is over the ciphertext envelope, role-independent.
    commitment_hash = compute_commitment_hash(envelope)
    response = {
        "intent_id": intent_id,
        "encrypted_payload": envelope,
        "issuer": "Acme",
        "issuer_verified": True,
        "registered_at": "2026-05-02T00:00:00.000Z",
        "status": "active",
        "split_key": split_key_flag,
        "selective_disclosure": True,
        "disclosure_policy": json.dumps(policy),
        "encrypted_key_map": encrypted_key_map,
        "commitment_hash": commitment_hash,
        "commitment_version": 2,
    }
    return master_key, response


def test_verify_selective_intent_full_role_decrypts_all():
    payload = {"name": "Alice", "amount": 100, "ssn": "111-22-3333"}
    policy = {"bank": ["amount"]}
    master_key, response = _build_selective_intent_response(payload, policy)

    session = _FakeSession([_FakeResponse(200, response)])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.verify_selective_intent(
        retrieval_id="vp_sel_x",
        key=master_key,
        role="full",
    )
    assert result.payload == payload
    assert result.integrity_verified is True


def test_verify_selective_intent_partial_role_redacts():
    payload = {"name": "Alice", "amount": 100, "ssn": "111-22-3333"}
    policy = {"bank": ["amount"]}
    master_key, response = _build_selective_intent_response(payload, policy)

    session = _FakeSession([_FakeResponse(200, response)])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.verify_selective_intent(
        retrieval_id="vp_sel_x",
        key=master_key,
        role="bank",
    )
    assert result.payload["amount"] == 100
    assert result.payload["name"] == "[REDACTED]"
    assert result.payload["ssn"] == "[REDACTED]"
    # C-1: the commitment is over the ciphertext envelope, so integrity is
    # now verified for ANY role — not just "full" (it no longer needs the
    # decrypted plaintext).
    assert result.integrity_verified is True


def test_verify_selective_intent_invalid_role_raises():
    payload = {"name": "Alice", "amount": 100}
    policy = {"bank": ["amount"]}
    master_key, response = _build_selective_intent_response(payload, policy)

    session = _FakeSession([_FakeResponse(200, response)])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError) as exc:
        client.verify_selective_intent(
            retrieval_id="vp_sel_x",
            key=master_key,
            role="nonexistent",
        )
    assert exc.value.code == "invalid_role"


# ---------------------------------------------------------------------------
# Time-Locked Verification (Patent D)
# ---------------------------------------------------------------------------

from datetime import datetime, timedelta, timezone

from validpay._timelock import to_api_time


def _iso_in(seconds: int) -> str:
    """Build an ISO-8601 UTC timestamp ``seconds`` from now (negative = past)."""
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def test_create_intent_with_time_lock():
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_tl_1", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    vf = _iso_in(60)
    vu = _iso_in(3600)
    result = client.create_intent(
        document_type="check",
        payload={"a": 1},
        valid_from=vf,
        valid_until=vu,
    )
    assert result.retrieval_id == "vp_tl_1"
    sent = json.loads(session.calls[0]["data"])
    assert sent["valid_from"] == to_api_time(vf)  # sent as ...Z (the API refuses +00:00)
    assert sent["valid_until"] == to_api_time(vu)


def test_create_intent_time_lock_validation():
    client = ValidPayClient(api_key="k", session=_FakeSession([]))
    vf = _iso_in(3600)
    vu = _iso_in(60)  # before valid_from
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(
            document_type="check",
            payload={"a": 1},
            valid_from=vf,
            valid_until=vu,
        )
    assert exc.value.code == "invalid_argument"


def test_create_intent_with_only_valid_from():
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_tl_2", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    vf = _iso_in(60)
    client.create_intent(document_type="check", payload={"a": 1}, valid_from=vf)
    sent = json.loads(session.calls[0]["data"])
    assert sent["valid_from"] == to_api_time(vf)  # sent as ...Z (the API refuses +00:00)
    assert "valid_until" not in sent


def test_create_intent_with_only_valid_until():
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_tl_3", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    vu = _iso_in(3600)
    client.create_intent(document_type="check", payload={"a": 1}, valid_until=vu)
    sent = json.loads(session.calls[0]["data"])
    assert sent["valid_until"] == to_api_time(vu)
    assert "valid_from" not in sent


def test_create_intent_without_time_lock():
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_tl_4", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    client.create_intent(document_type="check", payload={"a": 1})
    sent = json.loads(session.calls[0]["data"])
    assert "valid_from" not in sent
    assert "valid_until" not in sent


def test_verify_intent_time_lock_valid():
    real_key = generate_key()
    plaintext = json.dumps({"x": 1})
    blob = encrypt(plaintext, real_key)
    vf = _iso_in(-3600)
    vu = _iso_in(3600)
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_tl_v",
            "encrypted_payload": blob,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "valid_from": vf,
            "valid_until": vu,
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.verify_intent(retrieval_id="vp_tl_v", key=real_key)
    assert result.time_lock_status == "valid"
    assert result.valid_from == vf
    assert result.valid_until == vu


def test_verify_intent_time_lock_not_yet_valid():
    real_key = generate_key()
    plaintext = json.dumps({"x": 1})
    blob = encrypt(plaintext, real_key)
    vf = _iso_in(3600)
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_tl_n",
            "encrypted_payload": blob,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "valid_from": vf,
            "valid_until": None,
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    # Critical: must NOT raise; surface status on the result instead.
    result = client.verify_intent(retrieval_id="vp_tl_n", key=real_key)
    assert result.time_lock_status == "not_yet_valid"
    assert result.valid_from == vf


def test_verify_intent_time_lock_expired():
    real_key = generate_key()
    plaintext = json.dumps({"x": 1})
    blob = encrypt(plaintext, real_key)
    vu = _iso_in(-3600)
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_tl_e",
            "encrypted_payload": blob,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "valid_from": None,
            "valid_until": vu,
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.verify_intent(retrieval_id="vp_tl_e", key=real_key)
    assert result.time_lock_status == "expired"
    assert result.valid_until == vu


def test_verify_intent_no_time_lock():
    real_key = generate_key()
    plaintext = json.dumps({"x": 1})
    blob = encrypt(plaintext, real_key)
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_tl_none",
            "encrypted_payload": blob,
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
        }),
    ])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    result = client.verify_intent(retrieval_id="vp_tl_none", key=real_key)
    assert result.time_lock_status is None
    assert result.valid_from is None
    assert result.valid_until is None


def test_verify_split_key_intent_time_lock():
    payload = {"a": 1}
    vf = _iso_in(-3600)
    vu = _iso_in(3600)
    share_a, stored = _legacy_split_key_fixture("check", payload, vf, vu)

    verify_session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_tl_sk",
            "encrypted_payload": stored["encrypted_payload"],
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-05-02T00:00:00.000Z",
            "status": "active",
            "split_key": True,
            "commitment_hash": stored["commitment_hash"],
            "commitment_version": 2,
            "encryption_version": 2,
            "document_type": "check",
            "valid_from": vf,
            "valid_until": vu,
        }),
        _FakeResponse(200, {"intent_id": "vp_tl_sk", "fragment_b": stored["key_fragment_b"]}),
    ])
    verifier = ValidPayClient(api_key="k", base_url="https://api.example.test", session=verify_session)
    result = verifier.verify_split_key_intent(retrieval_id="vp_tl_sk", share_a=share_a)
    assert result.time_lock_status == "valid"
    assert result.valid_from == vf
    assert result.valid_until == vu




def test_validity_window_is_sent_as_the_api_accepts_it_ending_in_z():
    """Second reader on the kits (item 3): the API refuses '+00:00' times
    (400 invalid_body). The client sends UTC, whole milliseconds, ending in
    Z, and binds that same value into the encryption."""
    session = _FakeSession([
        _FakeResponse(201, {"retrieval_id": "vp_abc123def456", "status": "active", "qr_mac": "AbCd12-_"}),
    ])
    client = ValidPayClient(api_key="test_key", base_url="https://api.example.test", session=session)
    result = client.create_intent(
        document_type="certificate_of_insurance",
        payload={"policy": "GL-1001"},
        valid_from="2026-08-01T00:00:00.123456+00:00",
        valid_until="2027-08-01T07:30:00-05:00",
    )
    sent = json.loads(session.calls[0]["data"])
    assert sent["valid_from"] == "2026-08-01T00:00:00.123Z"
    assert sent["valid_until"] == "2027-08-01T12:30:00.000Z"
    full_key = combine_key_pieces(result.key, [p["piece"] for p in sent["pieces"]])
    aad = build_aad("certificate_of_insurance", sent["valid_from"], sent["valid_until"])
    assert json.loads(decrypt(sent["encrypted_payload"], full_key, aad)) == {"policy": "GL-1001"}


def test_validity_window_without_a_time_zone_is_refused():
    client = ValidPayClient(api_key="test_key", base_url="https://api.example.test", session=_FakeSession([]))
    with pytest.raises(ValidPayError) as err:
        client.create_intent(document_type="t", payload={}, valid_from="2026-08-01T00:00:00")
    assert err.value.code == "invalid_argument"


def test_verify_intent_returns_the_original_file_of_a_file_seal():
    """Second reader on the kits (item 4): a file seal's payload is the
    original file (a PDF is neither UTF-8 nor JSON); verify_intent returns
    its bytes and MIME type, as the README promises."""
    from validpay import encrypt_bytes

    real_key = generate_key()
    original = b"%PDF-1.7\n\xff\xfe\x00 a binary file \x80"
    blob = encrypt_bytes(original, real_key)
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_file_1",
            "encrypted_payload": blob,
            "status": "active",
            "file_content_type": "application/pdf",
            "file_size_bytes": len(original),
        }),
    ])
    client = ValidPayClient(api_key="unused", base_url="https://api.example.test", session=session)
    result = client.verify_intent(retrieval_id="vp_file_1", key=real_key)
    assert result.payload == original
    assert result.file_content_type == "application/pdf"


def test_verify_intent_non_json_payload_without_file_metadata_is_invalid_payload():
    real_key = generate_key()
    from validpay import encrypt_bytes

    session = _FakeSession([
        _FakeResponse(200, {"intent_id": "vp_x", "encrypted_payload": encrypt_bytes(b"\xff\x00", real_key), "status": "active"}),
    ])
    client = ValidPayClient(api_key="unused", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError) as err:
        client.verify_intent(retrieval_id="vp_x", key=real_key)
    assert err.value.code == "invalid_payload"


@pytest.mark.parametrize("bad", [None, "", "short", "has spaces in it!"])
def test_a_seal_without_its_anti_fake_code_fails_loudly(bad):
    """Second reader on the kits: an End-Cell 201 without a valid qr_mac
    would give a verify URL with no ?m=, which stops opening once the rail
    requires the code. The kit raises, naming the sealed id, instead."""
    body = {"retrieval_id": "vp_nomac", "status": "active"}
    if bad is not None:
        body["qr_mac"] = bad
    session = _FakeSession([_FakeResponse(201, body)])
    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError) as err:
        client.create_intent(document_type="check", payload={"a": 1})
    assert err.value.code == "qr_mac_missing"
    assert "vp_nomac" in str(err.value)
    assert err.value.details == {"retrieval_id": "vp_nomac"}


@pytest.mark.parametrize("flag, required", [(True, True), (False, False), (None, False)])
def test_verify_intent_requires_the_rail_binding_exactly_when_the_api_says_so(monkeypatch, flag, required):
    """rail_binding (ValidPay Command, 12-07): the API's own answer decides
    whether the rail must answer content-bound (sig_v 2)."""
    import validpay.client as client_mod

    seen = {}

    def fake_rail(*args, **kwargs):
        seen.update(kwargs)
        raise ValidPayError("stop_here", "captured")

    monkeypatch.setattr(client_mod, "fetch_rail_piece", fake_rail)
    intent = {"intent_id": "vp_rb", "encrypted_payload": encrypt("{}", generate_key()), "status": "active", "end_cell": True}
    if flag is not None:
        intent["rail_binding"] = flag
    session = _FakeSession([
        _FakeResponse(200, intent),
        _FakeResponse(200, {"intent_id": "vp_rb", "end_cell": True, "holders": ["platform"], "pieces": {"platform": generate_key()}}),
    ])
    client = ValidPayClient(api_key="unused", base_url="https://api.example.test", session=session)
    with pytest.raises(ValidPayError):
        client.verify_intent(retrieval_id="vp_rb", key=generate_key(), qr_mac="AbCd12-_")
    assert seen["require_binding"] is required
