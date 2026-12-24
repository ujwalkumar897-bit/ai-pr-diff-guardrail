"""Sample Project 6: Payment Processing Service (mocked provider, idempotency, log redaction)."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass

logger = logging.getLogger("payments")


@dataclass
class ChargeResult:
    transaction_id: str
    status: str
    idempotency_key: str


def redact_card(card_number: str) -> str:
    digits = "".join(c for c in card_number if c.isdigit())
    return f"****-****-****-{digits[-4:]}" if len(digits) >= 4 else "****"


def process_mock_charge(
    amount_cents: int, idempotency_key: str, card_last4: str
) -> ChargeResult:
    if amount_cents <= 0:
        raise ValueError("amount_cents must be positive")
    _gateway_key = os.environ.get("MOCK_PAYMENT_GATEWAY_KEY", "")
    logger.info("Processing charge idempotency_key=%s card=****%s", idempotency_key, card_last4)
    return ChargeResult(
        transaction_id=f"txn_mock_{idempotency_key[:8]}",
        status="succeeded" if _gateway_key != "fail" else "declined",
        idempotency_key=idempotency_key,
    )
