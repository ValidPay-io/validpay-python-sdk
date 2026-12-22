"""W7, VP-176's road: with the API's EXPIRED_KEY_REFUSAL_ENABLED on (off by
default), the public fragment endpoint answers 200
{"error": "intent_expired", "expired_at", "message"} instead of the key piece.
verify_intent raises a typed IntentExpiredError: still a ValidPayError with
code "intent_expired", its message the API's own sentence, its date in
expired_at. The body is the API's, as ValidPay-API's src/routes/intent.ts and
src/services/expiredDocument.ts write it."""

import validpay
from validpay import IntentExpiredError, ValidPayClient, ValidPayError
from validpay.crypto import generate_key

from tests.test_client import _FakeResponse, _FakeSession

UNTIL = "2026-01-31T00:00:00.000Z"
SENTENCE = "This document expired on 2026-01-31. Ask the issuer for a current one."


def _client_answering(fragment_body):
    session = _FakeSession([
        _FakeResponse(200, {
            "intent_id": "vp_expired0001",
            "encrypted_payload": "AAAA",
            "issuer": "Acme",
            "issuer_verified": True,
            "registered_at": "2026-01-01T00:00:00.000Z",
            "status": "active",
            "split_key": True,
            "valid_until": UNTIL,
        }),
        _FakeResponse(200, fragment_body),
    ])
    return ValidPayClient(api_key="unused", base_url="https://api.example.test", session=session)


def _raised(client):
    try:
        client.verify_intent(retrieval_id="vp_expired0001", key=generate_key())
    except ValidPayError as e:  # noqa: PERF203
        return e
    raise AssertionError("verify_intent did not raise")


def test_expired_raises_intent_expired_error_with_the_api_sentence_and_date():
    e = _raised(_client_answering({"error": "intent_expired", "expired_at": UNTIL, "message": SENTENCE}))
    assert isinstance(e, IntentExpiredError)
    assert isinstance(e, ValidPayError)
    assert e.code == "intent_expired"
    assert e.message == SENTENCE
    assert str(e) == SENTENCE
    assert e.expired_at == UNTIL
    assert e.details == {"error": "intent_expired", "expired_at": UNTIL, "message": SENTENCE}


def test_expired_without_a_sentence_keeps_the_old_text_still_typed():
    e = _raised(_client_answering({"error": "intent_expired"}))
    assert isinstance(e, IntentExpiredError)
    assert e.message == "Fragment retrieval failed: intent_expired"
    assert e.expired_at is None


def test_every_other_refusal_is_unchanged():
    e = _raised(_client_answering({"error": "intent_revoked"}))
    assert type(e) is ValidPayError
    assert e.code == "intent_revoked"
    assert e.message == "Fragment retrieval failed: intent_revoked"


def test_exported_from_the_package():
    assert "IntentExpiredError" in validpay.__all__
    assert validpay.IntentExpiredError is IntentExpiredError
