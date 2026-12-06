import json
import hashlib
import hmac
from datetime import datetime, timezone
import pytest

from handler import execute_action, handle_webhook


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------
def _checksum(payload: dict) -> str:
    """SHA256 checksum of a JSON payload with sorted keys."""
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _hmac_signature(payload: dict, secret: str) -> str:
    """Replicate the internal HMAC calculation."""
    msg = json.dumps(payload, sort_keys=True).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


# ----------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------
def test_sync_affiliate_payout_data_basic():
    payload = {
        "merchant_id": "shop_88291044",
        "order_id": "tt_order_992837465",
        "affiliate_commission_rate": 0.12,
        "shipping_subsidy_amount": 15.5,
        "state_nexus_threshold_met": True,
        "tax_withholding_rate": 0.085,
        "currency": "BRL",
    }
    result = execute_action("sync_affiliate_payout_data", payload, {})
    # Core invariants
    assert result["status"] == "synced"
    assert result["merchant_id"] == payload["merchant_id"]
    # Timestamp must be ISO‑8601 UTC
    ts = datetime.fromisoformat(result["timestamp"])
    assert ts.tzinfo == timezone.utc
    # Checksum must match the payload
    assert result["checksum"] == _checksum(payload)


def test_calculate_state_tax_nexus_exposure_edge_cases():
    # Edge case: false nexus, rate as string, large subsidy
    payload = {
        "state_nexus_threshold_met": False,
        "tax_withholding_rate": "0.1234",
        "shipping_subsidy_amount": 1_000_000.5678,
    }
    result = execute_action("calculate_state_tax_nexus_exposure", payload, {})
    assert result["nexus_active"] is False
    # Expected liability = subsidy * rate (rounded by Decimal logic)
    expected = float(
        (payload["shipping_subsidy_amount"] * float(payload["tax_withholding_rate"]))
    )
    assert pytest.approx(result["estimated_liability"], rel=1e-4) == expected
    assert result["compliance_status"] == "CLEAR"

    # Edge case: true nexus, zero rate
    payload2 = {
        "state_nexus_threshold_met": True,
        "tax_withholding_rate": 0,
        "shipping_subsidy_amount": 0,
    }
    result2 = execute_action("calculate_state_tax_nexus_exposure", payload2, {})
    assert result2["nexus_active"] is True
    assert result2["estimated_liability"] == 0.0
    assert result2["compliance_status"] == "AT_RISK"


def test_reconcile_net_margin_after_tax_complex():
    payload = {
        "affiliate_commission_rate": 0.15,
        "shipping_subsidy_amount": 20.0,
        "tax_withholding_rate": 0.07,
        "order_value": 500.0,
        "currency": "USD",
    }
    result = execute_action("reconcile_net_margin_after_tax", payload, {})
    bd = result["breakdown"]
    # Manual calculation using the same formula
    gross = 500.0
    commission = gross * 0.15
    tax_impact = (gross - commission + 20.0) * 0.07
    net_margin = (gross - commission + 20.0) - tax_impact

    assert bd["gross_revenue"] == pytest.approx(gross)
    assert bd["commission_deduction"] == pytest.approx(commission)
    assert bd["tax_withheld"] == pytest.approx(tax_impact)
    assert bd["net_margin"] == pytest.approx(net_margin)
    assert result["currency"] == "USD"
    assert result["reconciled"] is True

    # Zero‑value edge: all numeric inputs zero
    zero_payload = {
        "affiliate_commission_rate": 0,
        "shipping_subsidy_amount": 0,
        "tax_withholding_rate": 0,
        "order_value": 0,
    }
    zero_res = execute_action("reconcile_net_margin_after_tax", zero_payload, {})
    zero_bd = zero_res["breakdown"]
    for key in zero_bd:
        assert zero_bd[key] == 0.0
    assert zero_res["reconciled"] is True


def test_handle_webhook_success_and_invalid_signature():
    payload = {
        "order_id": "tt_order_123",
        "affiliate_commission_rate": 0.10,
        "shipping_subsidy_amount": 5.0,
        "tax_withholding_rate": 0.05,
        "order_value": 200.0,
        "currency": "BRL",
    }
    secret = "super_secret_key"
    signature = _hmac_signature(payload, secret)

    tenant_ctx = {"webhook_secret": secret, "signature": signature}
    result = handle_webhook("order.paid", payload, tenant_ctx)

    assert result["handled"] is True
    assert result["event_type"] == "order.paid"
    # Verify processed_at is a valid UTC ISO timestamp
    processed = datetime.fromisoformat(result["processed_at"])
    assert processed.tzinfo == timezone.utc
    # Data should contain the reconciliation breakdown
    data = result["data"]
    assert "breakdown" in data
    assert data["currency"] == "BRL"

    # Now tamper with signature
    tenant_ctx_bad = {"webhook_secret": secret, "signature": "invalid"}
    bad_result = handle_webhook("order.paid", payload, tenant_ctx_bad)
    assert bad_result["handled"] is False
    assert bad_result["reason"] == "invalid_signature"


def test_execute_action_unknown_action():
    unknown = execute_action("non_existent_action", {}, {})
    assert unknown["status"] == "error"
    assert "Unknown action" in unknown["message"]