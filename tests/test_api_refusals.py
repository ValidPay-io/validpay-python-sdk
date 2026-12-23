"""Kits re-check 2026-12-21: the API's refusals since Dec 7 (the one
document-type policy, a confirmed e-mail, an overdue payment, narrow keys)
and its 429s reach the caller as ValidPayError with the API's own code,
status and sentence; a 429 carries retry_after. Bodies are the API's, copied
from land-b-api (origin/main 2c8d168 and the payments release 017b892).
Also: the webhook signature helper (SDK-12)."""

from __future__ import annotations

import email.utils
import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional

import pytest

from validpay import (
    SIGNATURE_HEADER,
    ValidPayClient,
    ValidPayError,
    verify_webhook_signature,
)

VERIFIED = {
    "error": "verified_account_required",
    "code": "VERIFIED_ACCOUNT_REQUIRED",
    "message": 'Document type "wire_instructions" can only be sealed by a verified account. '
    "Get verified at validpay.com/app/get-verified to unlock it.",
    "verify_url": "https://validpay.com/app/get-verified",
}
EMAIL = {
    "error": "email_not_confirmed",
    "code": "EMAIL_NOT_CONFIRMED",
    "message": "Please confirm your email address first. We sent you a link when you signed up; "
    "you can send a new one from Settings.",
}
OVERDUE = {
    "error": "payment_overdue",
    "code": "PAYMENT_OVERDUE",
    "message": "Sealing is paused because your last payment didn't go through. Update your payment "
    "method in Billing to continue. Documents you already sealed still verify.",
    "plan": "starter",
}
LIMIT = {
    "error": "document_limit_reached",
    "code": "DOCUMENT_LIMIT_REACHED",
    "message": "Free tier limit reached (50 documents / month). Upgrade to Starter for 200 documents / month.",
    "limit": 50,
    "plan": "free",
    "upgrade_url": "https://validpay.com/pricing",
}


class _Resp:
    def __init__(self, status_code: int, body: Any, headers: Optional[Dict[str, str]] = None):
        self.status_code = status_code
        self.text = json.dumps(body) if body is not None else ""
        self.ok = 200 <= status_code < 300
        self.headers = headers or {}


class _Session:
    def __init__(self, responses: List[_Resp]):
        self._responses = list(responses)

    def request(self, method, url, headers=None, data=None, timeout=None):
        return self._responses.pop(0)


def _client(*responses: _Resp) -> ValidPayClient:
    return ValidPayClient(api_key="vp_live_test", base_url="https://api.example.test", session=_Session(list(responses)))


@pytest.mark.parametrize(
    "status,body",
    [(403, VERIFIED), (403, EMAIL), (402, OVERDUE), (402, LIMIT)],
    ids=["verified_account_required", "email_not_confirmed", "payment_overdue", "document_limit_reached"],
)
def test_seal_refusal_is_typed_with_the_api_sentence(status, body):
    client = _client(_Resp(status, body))
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="wire_instructions", payload={"a": 1})
    err = exc.value
    assert err.code == body["error"]
    assert err.status == status
    assert f"failed: {status} {body['error']}" in err.message
    assert body["message"] in err.message
    assert body["message"] in str(err)
    assert err.details == body
    assert err.retry_after is None


def test_file_seal_refusal_is_typed_too():
    client = _client(_Resp(403, VERIFIED))
    with pytest.raises(ValidPayError) as exc:
        client.create_file_intent(document_type="title", file=b"%PDF-1.4 test")
    assert exc.value.code == "verified_account_required"
    assert exc.value.details["verify_url"] == "https://validpay.com/app/get-verified"


@pytest.mark.parametrize("code", ["missing_api_key", "invalid_api_key"])
def test_key_refusals_keep_the_api_code(code):
    client = _client(_Resp(401, {"error": code, "code": code.upper()}))
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="invoice", payload={})
    assert exc.value.code == code
    assert exc.value.status == 401


def test_expired_key_and_scope_carry_the_sentence():
    client = _client(_Resp(401, {
        "error": "api_key_expired",
        "message": "This API key has ended. Create a new key with only the permissions it needs in the developer console.",
    }))
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="invoice", payload={})
    assert exc.value.code == "api_key_expired"
    assert "This API key has ended." in exc.value.message

    client = _client(_Resp(403, {
        "error": "insufficient_scope",
        "message": "This API key does not have the 'intent:revoke' scope.",
        "required_scope": "intent:revoke",
    }))
    with pytest.raises(ValidPayError) as exc:
        client.revoke_intent("vp_abc")
    assert exc.value.code == "insufficient_scope"
    assert "'intent:revoke' scope" in exc.value.message
    assert exc.value.details["required_scope"] == "intent:revoke"


def test_429_retry_after_from_the_header():
    client = _client(_Resp(
        429,
        {"error": "rate_limited", "code": "RATE_LIMIT_EXCEEDED",
         "message": "API key has exceeded 600 requests in the past minute. Try again in 17s.",
         "retry_after_seconds": 17},
        {"Retry-After": "17"},
    ))
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="invoice", payload={})
    assert exc.value.code == "rate_limited"
    assert exc.value.status == 429
    assert exc.value.retry_after == 17
    assert "Try again in 17s." in exc.value.message


def test_429_header_only_body_without_sentence():
    client = _client(_Resp(429, {"error": "rate_limited"}, {"Retry-After": "42"}))
    with pytest.raises(ValidPayError) as exc:
        client.verify_intent("vp_abc", "a2V5")
    assert exc.value.retry_after == 42
    assert "try again in 42s" in exc.value.message


def test_429_retry_after_from_the_body_and_from_an_http_date():
    client = _client(_Resp(429, {"error": "rate_limited", "retry_after_seconds": 5}))
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="invoice", payload={})
    assert exc.value.retry_after == 5

    when = email.utils.formatdate(time.time() + 30, usegmt=True)
    client = _client(_Resp(429, {"error": "rate_limited"}, {"Retry-After": when}))
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="invoice", payload={})
    assert 28 <= exc.value.retry_after <= 31


def test_retry_after_only_on_429():
    client = _client(_Resp(503, {"error": "rail_not_configured"}, {"Retry-After": "9"}))
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="invoice", payload={})
    assert exc.value.retry_after is None


def test_a_response_without_headers_still_raises_cleanly():
    class _Bare:
        status_code = 429
        text = json.dumps({"error": "rate_limited"})
        ok = False

    client = ValidPayClient(api_key="k", base_url="https://api.example.test", session=type(
        "S", (), {"request": lambda self, *a, **k: _Bare()})())
    with pytest.raises(ValidPayError) as exc:
        client.create_intent(document_type="invoice", payload={})
    assert exc.value.code == "rate_limited"
    assert exc.value.retry_after is None


# ── Webhook signature (SDK-12) ─────────────────────────────────────────────

SECRET = "test_webhook_secret_fixture"
BODY = '{"type":"intent.created","data":{"intent_id":"vp_abc123"}}'
T = 1766361600
# Computed with Node's crypto exactly as the API signs (services/webhookSignature.ts).
NODE_VECTOR = "7e62f802822de16fed3aeca175f941c31f429a75dc7eddaf94776e6b9c233d9f"


def test_webhook_matches_the_api_signing_vector():
    header = f"t={T},v1={NODE_VECTOR}"
    result = verify_webhook_signature(header, BODY, SECRET, now_seconds=T + 10)
    assert result.valid and result.timestamp == T
    assert bool(result)
    assert verify_webhook_signature(header, BODY.encode("utf-8"), SECRET, now_seconds=T).valid
    assert SIGNATURE_HEADER == "X-ValidPay-Signature"


def test_webhook_refusals():
    good = f"t={T},v1={NODE_VECTOR}"
    assert verify_webhook_signature(None, BODY, SECRET).reason == "missing_header"
    assert verify_webhook_signature("garbage", BODY, SECRET).reason == "malformed_header"
    assert verify_webhook_signature(f"t={T},v1=zz", BODY, SECRET).reason == "malformed_header"
    assert verify_webhook_signature(f"t={T},v2={'a' * 64}", BODY, SECRET, now_seconds=T).reason == "unsupported_version"
    assert verify_webhook_signature(good, BODY + " ", SECRET, now_seconds=T).reason == "bad_signature"
    assert verify_webhook_signature(good, BODY, "other_secret", now_seconds=T).reason == "bad_signature"
    stale = verify_webhook_signature(good, BODY, SECRET, now_seconds=T + 301)
    assert not stale and stale.reason == "timestamp_outside_tolerance"
    assert verify_webhook_signature(good, BODY, SECRET, now_seconds=T + 301, tolerance_seconds=600).valid


def test_webhook_header_order_and_unknown_keys():
    sig = hmac.new(SECRET.encode(), f"{T}.{BODY}".encode(), hashlib.sha256).hexdigest().upper()
    assert verify_webhook_signature(f"v1={sig}, t={T}, x=1", BODY, SECRET, now_seconds=T).valid
