# ValidPay Python SDK

Official Python SDK for the [ValidPay](https://validpay.com) document sealing
API. It encrypts documents on your machine (AES-256-GCM) and seals them with
**End-Cell**: the key is split three ways, between the QR on the document,
the ValidPay platform and the independent KeyHalve rail. No single party can
unseal it alone. A seal is **tamper-evident**: any change to the sealed
document is detectable when it is verified.

Scanning a document's QR shows the receiver exactly what the issuer sealed,
so a person can compare it with the paper in hand. It does not prove that the
paper itself is genuine.

The encryption format matches the
[Node.js SDK](https://github.com/ValidPay-io/validpay-node-sdk): a document
sealed with one can be verified with the other.

## Install

```bash
pip install validpay
```

Requires Python 3.10+. Optional extras: `validpay[pdf]` to stamp the QR onto a
PDF, `validpay[binding]` for the picture-hash helper.

## Quick start

```python
from validpay import ValidPayClient

client = ValidPayClient(api_key="vp_live_xxx")

# Seal. The payload is encrypted locally; only the encrypted copy and two of
# the three key pieces leave your machine (one to the platform, one to the
# KeyHalve rail). result.key is the third piece: it goes in the QR.
result = client.create_intent(
    document_type="invoice",
    payload={"invoice_number": "INV-1042", "total": 1500.00, "due": "2027-01-15"},
)
print(result.retrieval_id)  # vp_abc123def456
print(result.qr_mac)        # the one-time anti-fake code (see below)
print(result.verify_url())  # https://verify.keyhalve.com/verify/vp_...?m=...#key=...

# Verify. No API key is needed for this.
verification = client.verify_intent(
    result.retrieval_id,
    result.key,
    qr_mac=result.qr_mac,
)
print(verification.payload)          # the decrypted dict
print(verification.issuer)           # "Acme Corp"
print(verification.issuer_verified)  # True once Acme's business is verified
print(verification.status)           # "active" (a revoked document raises; see Revocation)
```

### The anti-fake code (`qr_mac`)

When a document is sealed, the KeyHalve rail issues a short code for it,
**once**. It must be part of the verify URL (`?m=`) the QR carries, or the
document does not open. `result.verify_url()` and `embed_qr(..., qr_mac=...)`
put it there for you. Keep it with the document; it cannot be issued again.

A verifier holding a scanned URL can read all three values from it:

```python
from validpay import parse_verify_url

p = parse_verify_url(scanned_url)
client.verify_intent(p.retrieval_id, p.key, qr_mac=p.qr_mac)
```

If the code is missing or wrong, `verify_intent` raises `ValidPayError` with
code `qr_mac_required` or `qr_mac_invalid`.

### Sealing a file and placing the QR on it (`embed_qr`)

```bash
pip install "validpay[pdf]"
```

```python
from validpay import ValidPayClient, QrPlacement, embed_qr

client = ValidPayClient(api_key="vp_live_...")

with open("invoice.pdf", "rb") as f:
    original = f.read()

res = client.create_file_intent(
    document_type="invoice", file=original, file_content_type="application/pdf",
)

stamped = embed_qr(
    original, res.retrieval_id, res.key,
    # 90pt (1.25in) QR, 36pt in from the bottom-right corner.
    QrPlacement(anchor="bottom-right", x=36, y=36, width=90),
    qr_mac=res.qr_mac,
)
with open("invoice-with-qr.pdf", "wb") as f:
    f.write(stamped)
```

The verifier gets back the original file you sealed and can compare it with
the stamped copy.

**The placement contract** (identical to the Node SDK and the developer
console's "Try it" tool):

| field    | meaning | default |
| -------- | ------- | ------- |
| `anchor` | which page corner the insets are measured from (`top-left`/`top-right`/`bottom-left`/`bottom-right`) | `top-left` |
| `x`      | horizontal inset from that corner's vertical edge | — |
| `y`      | vertical inset from that corner's horizontal edge | — |
| `width`  | QR side length (it is square) | — |
| `units`  | `pt` (1/72in) / `mm` / `in` | `pt` |
| `page`   | 1-based page number | `1` |

Coordinates refer to the page as a viewer shows it, after cropping and rotation.

Keep the QR at least about 72pt (1in) wide so it scans once printed:
`embed_qr` warns below that and raises if the placement runs off the page.

Under the QR goes one line, `verify.keyhalve.com`, in the QR's color. It takes
about 10pt under a 1in QR and 16pt under a 2in one: keep that strip of the page
clear. When the QR sits too low for it, the line goes just above the QR.

Using another PDF library? `build_verify_url(...)` and
`resolve_qr_rect(placement, page_w_pt, page_h_pt)` have no dependencies. The
page's size is its size as a viewer shows it. On a cropped or rotated page, PDF
libraries draw in the coordinates of the whole, unrotated sheet: convert the
rectangle, or let `embed_qr` place it.

### Validity window

```python
from datetime import datetime, timezone, timedelta

result = client.create_intent(
    document_type="certificate_of_insurance",
    payload={"policy": "GL-1001", "insured": "Acme Builders"},
    valid_from=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    valid_until=(datetime.now(timezone.utc) + timedelta(days=365)).isoformat(),
)

verified = client.verify_intent(result.retrieval_id, result.key, qr_mac=result.qr_mac)
print(verified.time_lock_status)  # "valid", "not_yet_valid" or "expired"
```

Pass any ISO-8601 time with a time zone, or an aware `datetime`. The kit
sends it the way the API accepts it: UTC, whole milliseconds, ending in `Z`
(`2026-08-01T00:00:00.000Z`). A time without a zone is refused.

The window is bound to the encrypted document, so it cannot be changed after
sealing. The SDK returns the document whatever the status; your application
decides what to do with a `not_yet_valid` or `expired` result.

### Sealing for the businesses you serve (`on_behalf_of`)

If you are a platform sealing for your own customers, name the business on
each seal. The verifier sees that business as the issuer, sealed through your
platform.

```python
result = client.create_intent(
    document_type="lease",
    payload={"unit": "4B", "term": "12mo"},
    on_behalf_of={
        "ref": "landlord_8675309",       # YOUR id for this business
        "name": "Smith Properties LLC",  # who the verifier sees
    },
)
```

### Revocation

An issuer can revoke or reinstate a document. Verifying a revoked document
raises `ValidPayError` with code `intent_revoked`; its message carries the
issuer's reason, and no document is returned.

```python
client.revoke_intent("vp_abc123def456", reason="Replaced by INV-1043")
client.reinstate_intent("vp_abc123def456", reason="Revoked by mistake")
history = client.get_revocation_history("vp_abc123def456")

from validpay import ValidPayError

try:
    client.verify_intent(retrieval_id, key, qr_mac=qr_mac)
except ValidPayError as exc:
    if exc.code == "intent_revoked":
        print("Revoked:", exc.message)
```

## Upgrading from 1.6

- `create_intent()` now seals with End-Cell and returns `qr_mac`. Put the code
  in the verify URL (`result.verify_url()`), or the document will not open.
- `create_file_intent()` seals with End-Cell too.
- Retired (they raise `ValidPayError` with code `retired`, because the API has
  refused these seals since 2026-07-22): the `split_key` argument,
  `create_split_key_intent()`, `create_selective_intent()`,
  `create_intent_batch()`, and `create_bound_intent(split_key=...,
  selective_disclosure=...)`.
- Documents sealed with older versions still verify with `verify_intent()`
  (and `verify_selective_intent()` for per-field ones).
- The offline cache (`OfflineCache`) is removed.
- Python 3.10 or newer is required (3.9 reached its end of life in October 2025).

## API

### `ValidPayClient(api_key, *, base_url=..., timeout=30.0, session=None)`

- `api_key`: your ValidPay API key (needed to seal).
- `base_url`: defaults to `https://api.validpay.com`.
- `timeout`: per-request timeout in seconds.
- `session`: an optional `requests.Session` (connection pooling, mocking).

### `client.create_intent(document_type, payload, *, valid_from=None, valid_until=None, on_behalf_of=None) -> CreateIntentResult`

Encrypts `payload` (any JSON-serializable value) under a new AES-256 key,
splits the key three ways and seals it. Returns `retrieval_id`, `key` (the QR's
piece) and `qr_mac`. The full key is never sent to anyone.

### `client.create_file_intent(document_type, file, *, file_name=None, file_content_type=None, ...) -> CreateIntentResult`

The same for raw file bytes (PDF, image, DOCX, ...).

### `client.verify_intent(retrieval_id, key, *, qr_mac=None) -> VerifyIntentResult`

Fetches the sealed copy and the server-side key pieces, checks the KeyHalve
rail's signed answer against a key pinned in the SDK (and that it is bound to
the same encrypted copy), rebuilds the key in memory and decrypts. `key` may
be standard base64 or the base64url form a verify link carries.

### Errors

Every SDK and API error is a `ValidPayError` with `code` (for example
`invalid_api_key`, `not_found`, `decryption_failed`, `qr_mac_required`,
`qr_mac_invalid`, `retired`), `status` (the HTTP status, when the API
answered) and `details` (the response body). When the API refused the call,
`message` ends with the API's own sentence, which says what to do next.

| `code` | HTTP | Meaning |
|---|---|---|
| `missing_api_key` / `invalid_api_key` | 401 | No API key was sent, or it is not a live key. |
| `api_key_expired` | 401 | The key has ended; create a new key in the developer console. |
| `insufficient_scope` | 403 | The key lacks the permission named in `details["required_scope"]`. |
| `verified_account_required` | 403 | This document type can only be sealed by a verified account (`details["verify_url"]`). |
| `email_not_confirmed` | 403 | Confirm the account's e-mail address before sealing. |
| `document_limit_reached` | 402 | The month's document limit is used (`details["upgrade_url"]`). |
| `payment_overdue` | 402 | Sealing is paused until the last payment goes through; sealed documents still verify. |
| `rate_limited` | 429 | Too many requests; `retry_after` is the number of seconds to wait. The SDK does not retry by itself. |

`rail_binding_missing` means the API says this document's rail piece is
content-bound but the rail's answer carries no content binding: treat the
document as not genuine.

`qr_mac_missing` means the API sealed the document but returned no anti-fake
code, so no working verify URL can be built: revoke that `retrieval_id`
(given in `details`) and seal again.

### Webhooks: `verify_webhook_signature(header_value, raw_body, secret)`

Every webhook delivery carries `X-ValidPay-Signature: t=<seconds>,v1=<hex>`.
Check it against the raw request body, before parsing it:

```python
from validpay import verify_webhook_signature

result = verify_webhook_signature(
    request.headers.get("X-ValidPay-Signature"),
    request.get_data(),          # the raw bytes as received
    WEBHOOK_SECRET,
)
if not result.valid:
    abort(400)                   # result.reason says why
```

It refuses a missing or malformed header, a wrong signature, and a time more
than five minutes from now (`tolerance_seconds=` to change it).

### Low-level crypto

```python
from validpay import generate_key, encrypt, decrypt

key = generate_key()
blob = encrypt('{"hello": "world"}', key)
assert decrypt(blob, key) == '{"hello": "world"}'
```

Wire format: `base64(iv[12] || authTag[16] || ciphertext)`.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT, see `LICENSE`.
