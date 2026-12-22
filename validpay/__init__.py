"""ValidPay Python SDK.

Public API:
    ValidPayClient — thin client for the ValidPay HTTP API
    ValidPayError  — exception type raised for all SDK / API errors
    CreateIntentResult, VerifyIntentResult — result dataclasses
    generate_key, encrypt, decrypt — low-level crypto helpers
"""

from .binding import (
    BindingComparisonResult,
    compare_binding_hashes,
    compute_binding_hash,
)
from .client import ValidPayClient
from .crypto import (
    build_aad,
    build_key_map,
    combine_key_shares,
    compute_commitment_hash,
    decrypt,
    decrypt_bytes,
    decrypt_fields,
    encrypt,
    encrypt_bytes,
    encrypt_fields,
    generate_key,
    split_key,
    split_key_pieces,
    combine_key_pieces,
)
from .errors import IntentExpiredError, ValidPayError
from .pdf import (
    MIN_RECOMMENDED_QR_PT,
    QrPlacement,
    ResolvedQrRect,
    ParsedVerifyUrl,
    build_verify_url,
    parse_verify_url,
    embed_qr,
    resolve_qr_rect,
)
from .types import CreateIntentResult, VerifyIntentResult
from .webhook import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    SIGNATURE_HEADER,
    WebhookVerifyResult,
    verify_webhook_signature,
)

__all__ = [
    "ValidPayClient",
    "ValidPayError",
    "IntentExpiredError",
    "CreateIntentResult",
    "VerifyIntentResult",
    "generate_key",
    "encrypt",
    "encrypt_bytes",
    "decrypt",
    "decrypt_bytes",
    "compute_commitment_hash",
    "build_aad",
    "split_key",
    "combine_key_shares",
    "split_key_pieces",
    "combine_key_pieces",
    "encrypt_fields",
    "build_key_map",
    "decrypt_fields",
    "compute_binding_hash",
    "compare_binding_hashes",
    "BindingComparisonResult",
    "QrPlacement",
    "ResolvedQrRect",
    "MIN_RECOMMENDED_QR_PT",
    "build_verify_url",
    "parse_verify_url",
    "ParsedVerifyUrl",
    "resolve_qr_rect",
    "embed_qr",
    "verify_webhook_signature",
    "WebhookVerifyResult",
    "SIGNATURE_HEADER",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
]

__version__ = "2.0.0"
