# Changelog

All notable changes to the ValidPay Python SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - unreleased

**Upgrading from 1.6.0 (breaking): what to change.**
- Use Python 3.10 or newer.
- Every seal now splits the key three ways (End-Cell). Put the one-time
  anti-fake code in the verify URL: `result.verify_url()`, or
  `build_verify_url(retrieval_id, key, qr_mac=result.qr_mac)`. A link without
  it does not open.
- Stop passing `split_key` and stop calling `create_split_key_intent()`,
  `create_selective_intent()` and `create_intent_batch()`: they now raise
  `ValidPayError("retired")`. Call `create_intent()` (or
  `create_file_intent()`) instead.
- Remove `OfflineCache` and `OfflineVerifyResult` from your code: verify
  with `verify_intent()`.
- Send validity times with a time zone (a time without one is refused).
- Handle `qr_mac_missing` on a seal (revoke that document and seal again)
  and `rail_binding_missing` on a verify (treat the document as not
  genuine).
- Documents sealed before keep verifying; nothing to change for them.

### Added

- `verify_webhook_signature()` checks the `X-ValidPay-Signature` header of a
  webhook delivery (HMAC-SHA256 over `t.<raw body>`, constant-time compare,
  five-minute window), the same rules as the Node SDK.
- `ValidPayError.retry_after`: on a 429, the seconds the API asks you to wait.

### Changed

- **Every QR `embed_qr()` stamps has one line under it,
  `verify.keyhalve.com`**, as on the website. It does not move the QR.
- An API refusal now says what to do: `ValidPayError.message` ends with the
  API's own sentence, and `code` / `status` / `details` are the API's. The
  README lists the codes: `verified_account_required`,
  `email_not_confirmed`, `payment_overdue`, `document_limit_reached`,
  `api_key_expired`, `insufficient_scope`, `missing_api_key`,
  `invalid_api_key`, `rate_limited`.
- **`create_intent()` and `create_file_intent()` seal with End-Cell by
  default** (the three-way key split). The API has refused the old
  single-key and two-share seals since 2026-07-22, so 1.6.0's defaults could
  not seal a document.
- **The anti-fake code is kept.** The seal result carries `qr_mac`, the
  one-time code the KeyHalve rail issues at sealing; the verify URL must carry
  it (`?m=`) or the document does not open. `CreateIntentResult.verify_url()`,
  `build_verify_url(..., qr_mac=)` and `embed_qr(..., qr_mac=)` put it there.
- `verify_intent(..., qr_mac=)` sends the code to the rail and checks the
  rail's content binding against the encrypted copy received. The rail's
  verdicts on the code surface as `qr_mac_required` / `qr_mac_invalid`.
- `verify_intent` accepts the base64url key a verify link carries.
- `verify_intent` opens a document sealed on the ValidPay dashboard (stored as
  iv, ciphertext, tag) as well as the kit's own order.
- `verify_intent` returns the original file's bytes (and
  `file_content_type`) for a file seal.
- The validity window is sent as the API accepts it: UTC, ending in `Z`.
- `parse_verify_url()` keeps a `+` in the key.
- **A seal whose answer carries no anti-fake code now raises**
  `ValidPayError("qr_mac_missing")`, naming the sealed `retrieval_id` (revoke
  it and seal again), instead of returning a result whose verify URL would
  stop opening.
- When the API marks a document `rail_binding: true` (its rail piece was
  deposited content-bound), `verify_intent` requires the rail's content-bound
  signature (`sig_v` 2) and refuses a v1-only or stripped rail answer with
  `rail_binding_missing`. Documents without the flag keep the older rule.
- `ValidPayError.details` never carries key material: pieces, fragments and
  signatures are shown as `"[withheld]"`.
- QR stamping works on pypdf 7 (the page is stamped through the writer).
- `__version__` now reports the package version (it said 1.5.0 in 1.6.0).

### Fixed

- **Cropped and rotated PDF pages.** `embed_qr()` places the QR on the page as a
  viewer shows it (`/CropBox`, `/Rotate`, `/UserUnit`), upright. Until now the
  place was taken from the whole sheet: on such a page the QR could land outside
  the visible part, sideways or in another corner.
- **PDF pages that share their content.** The QR for one of them no longer comes
  out on the others too, and the others keep what they show.
- **PDF pages whose own content leaves something open** (a `q` with no `Q`, a `Q` too
  many, a comment or a string that never ends, a text or a layer that is not closed, a
  shape that is never painted), also because it is cut off. Viewers show such a page
  without a word, but the QR landed elsewhere, in another size, or nowhere. It now lands
  where it lands on any other page, and the page looks as it did.
- A QR flush with the page's edge is no longer refused for a rounding error.
- **A document whose type has a letter outside ASCII (`"Façade permit"`) opens
  with every kit and on the website.** The type is bound into the encryption,
  and from 1.1.0 to 1.6.0 this kit wrote such a letter there in a form of its
  own: only this kit could open the document, and it could not open one sealed
  elsewhere. Documents sealed that way still open here; seal them again if they
  are to open elsewhere.
- A validity time with milliseconds in 2038 or 2039 could be bound one
  millisecond low, with the same effect.
- A `document_type` that holds half of a character (a lone surrogate) is refused
  with `invalid_argument` before anything is sent, and so is such text in
  `on_behalf_of`. The API could not keep it as it is, and a document whose type
  is bound into its encryption could not be opened again.

### Added

- `parse_verify_url()` reads the id, key and anti-fake code from a scanned
  verify URL.

### Removed

- The offline cache (`OfflineCache`, `OfflineVerifyResult`): it kept its key
  beside the data and could not check current documents.
- Retired, raising `ValidPayError("retired")`: the `split_key` argument,
  `create_split_key_intent()`, `create_selective_intent()`,
  `create_intent_batch()`, and `create_bound_intent(split_key=...,
  selective_disclosure=...)`. Documents sealed with them still verify.
- Support for Python 3.9 (end of life since October 2025): 2.0.0 needs Python
  3.10 or newer.
- The `check21/` folder and internal reference numbers in two module headers.

### Packaging

- The licence is declared as the SPDX expression `MIT` (setuptools 77 or
  newer builds the package).

The entries below are reworded in today's terms; what each release did is
unchanged.

## [1.6.0] - 2026-07-02

### Added

- **End-Cell issuance — `create_end_cell_intent()`** (recommended). Encrypts
  the payload locally and splits the AES key three ways: **ShareA** (returned
  as `result.key`, rides the QR) plus one share per holder (`holders`
  defaults to `["keyhalve", "platform"]`). No single party can unseal the
  document alone. Requires the API deployment to have End-Cell issuance
  enabled.
- **Rail verify.** `verify_intent` now detects End-Cell intents and fetches the
  independent KeyHalve rail share alongside the platform share, verifying the
  rail's Ed25519 signature against a **pinned** key (fail-closed) before
  recombining in memory and decrypting. One `verify_intent` call handles all
  share models.

### Changed

- **Canonical verify origin is now `https://verify.keyhalve.com`.**
  `build_verify_url` (and `embed_qr`) emit verify links on the canonical
  KeyHalve verifier origin by default.
- README leads with End-Cell (recommended): quick start and API reference
  document the three-way split first; the two-share seal stayed the
  `create_intent` default in this release.

## [1.5.0] - 2026-06-19

### Added

- **Platform delegation — `on_behalf_of`** (Fork B). Platforms that seal on
  behalf of the businesses they serve can declare which business each seal is
  for: pass `on_behalf_of={"ref": ..., "name": ...}` to `create_intent`,
  `create_file_intent`, `create_selective_intent`, or per-item in
  `create_intent_batch`. `ref` is your own id for the business (the dedupe key —
  same `ref` rolls up); `name` is who the verifier sees. The verifier sees that
  business as the issuer, attributed *through* your platform, at the `delegated`
  trust rung. The declaration is about identity only; the document stays
  encrypted.
- `verify_intent` now surfaces `verification_level` (`none` < `delegated` <
  `domain` < `business`) and `delegated_by` (`{"platform", "platform_level"}` or
  `None`) on `VerifyIntentResult`.

> Requires the ValidPay API with platform-delegation support (live 2026-06-19).

## [1.4.0] - 2026-06-17

### Added

- **QR placement — `embed_qr()`** plus the pure helpers `build_verify_url()`
  and `resolve_qr_rect()`, and the `QrPlacement` contract (anchor + x/y insets
  + width + units + page). Stamps a scannable verify QR onto a PDF so
  integrators stop hand-rolling QR rendering and guessing coordinates; the
  coordinate vocabulary is identical to the Node SDK and the developer
  console's "Try it" tool. Warns below the ~72pt scannable minimum and raises
  on off-page placement.
- New optional extra: `pip install "validpay[pdf]"` (`qrcode`, `Pillow`,
  `reportlab`, `pypdf`). The core SDK stays dependency-light — these load only
  when `embed_qr` is called.

## [1.3.0] - 2026-06-16

### Added

- **File mode — `create_file_intent()`** (Prompt 099). Seal a full document
  file (PDF, image, DOCX, …) end-to-end: pass the raw `bytes`, an optional
  `file_name` and `file_content_type`, and the SDK AES-256-GCM-encrypts the
  bytes locally (two-share by default in this release) and registers them. A
  verifier decrypts back the exact original bytes for a byte-for-byte match.
- Low-level `encrypt_bytes()` / `decrypt_bytes()` helpers for raw-bytes
  payloads (the existing `encrypt()` / `decrypt()` now delegate to them).

## [1.1.0] - 2026-06-12

### Changed

- **The two-share seal is now the default** (Prompt 094).
  `create_intent()` splits the AES key into two XOR shares: Share A is
  returned as `result.key`, Share B is stored on the ValidPay server.
  Neither share alone opens the document. Pass `split_key=False` for the
  single-key flow.
- `verify_intent()` now verifies two-share intents transparently: when
  the API marks an intent `split_key`, it fetches Share B from the
  fragment endpoint and XOR-combines it with the key you pass (Share A),
  instead of raising `split_key_required`. Single-key intents verify exactly
  as before.

### Deprecated

- `create_split_key_intent()` — now an alias for `create_intent()` (which
  seals two-share by default). Emits `DeprecationWarning`; will be removed
  in 2.0.

## [1.0.1] - 2026-06-08

### Changed

- `DEFAULT_BASE_URL` is now `https://api.validpay.com` (Prompt 086B —
  primary domain migrated from validpay.io). The legacy host keeps
  working via Cloudflare 301 redirects, so 1.0.0 installs are
  unaffected; new installs default to `.com`. The `base_url` constructor
  argument continues to override.
- README + `pyproject.toml` URLs (Homepage, Documentation) now point at
  `validpay.com`.

## [1.0.0] - 2026-05-03

### Added

- **Core client** (`ValidPayClient`) — create, verify, revoke, and reinstate
  document intents via the ValidPay API.
- **AES-256-GCM encryption** — client-side encryption/decryption with
  commitment hash verification.
- **Two-share verification** — XOR key splitting into Share A (document) and
  Share B (server). Neither alone decrypts.
- **Time-locked verification** — optional `valid_from` / `valid_until`
  windows with client-side enforcement.
- **Selective field disclosure** — per-field encryption with role-based
  disclosure policies.
- **Physical medium binding** — perceptual hashing and binding zone
  comparison for document-to-physical matching. Requires optional `binding`
  extra (`pip install validpay[binding]`).
- **Chain-of-custody tracking** — verification event audit log via the API.
- **Revocation** — revoke/reinstate intents without decrypting the payload.
- **A local cache** (`OfflineCache`) with staleness tracking and revocation
  sync (removed in 2.0.0).
- **Batch intent creation** — create up to 100 intents in a single API call.
- **115 automated tests** across 4 test modules.

[1.0.0]: https://github.com/ValidPay-io/validpay-python-sdk/releases/tag/v1.0.0
