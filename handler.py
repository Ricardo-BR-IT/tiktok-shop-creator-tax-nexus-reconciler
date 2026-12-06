import json
import hashlib
import hmac
import re
from decimal import Decimal, ROUND_HALF_UP, InvalidOperation
from datetime import datetime, timezone
from typing import Dict, Any, Optional

def _to_dec(val: Any, default: str = "0.0000") -> Decimal:
    """Safely convert input to Decimal for financial precision, handling booleans."""
    if isinstance(val, bool):
        val = 1 if val else 0
    try:
        return Decimal(str(val)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError, TypeError):
        return Decimal(default)

def _validate_tax_id(tax_id: str) -> bool:
    """Validates Brazilian CPF/CNPJ using basic length check."""
    clean = re.sub(r"\D", "", str(tax_id))
    return len(clean) in [11, 14]

def _calculate_hmac(payload: dict, secret: str) -> str:
    """Generates HMAC-SHA256 signature for webhook integrity."""
    msg = json.dumps(payload, sort_keys=True).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()

def execute_action(action: str, payload: dict, tenant_ctx: dict) -> dict:
    """Executes core FinOps logic for TikTok Shop tax reconciliation."""
    if action == "sync_affiliate_payout_data":
        return {
            "status": "synced",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "merchant_id": payload.get("merchant_id"),
            "checksum": hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        }

    elif action == "calculate_state_tax_nexus_exposure":
        nexus_met = bool(payload.get("state_nexus_threshold_met", False))
        rate = _to_dec(payload.get("tax_withholding_rate", 0.0))
        subsidy = _to_dec(payload.get("shipping_subsidy_amount", 0.0))
        return {
            "nexus_active": nexus_met,
            "estimated_liability": float(subsidy * rate),
            "compliance_status": "AT_RISK" if nexus_met else "CLEAR"
        }

    elif action == "reconcile_net_margin_after_tax":
        comm_rate = _to_dec(payload.get("affiliate_commission_rate", 0))
        subsidy = _to_dec(payload.get("shipping_subsidy_amount", 0))
        tax_rate = _to_dec(payload.get("tax_withholding_rate", 0))
        gross = _to_dec(payload.get("order_value", 100.0))
        
        commission = gross * comm_rate
        tax_impact = (gross - commission + subsidy) * tax_rate
        net_margin = (gross - commission + subsidy) - tax_impact
        
        return {
            "breakdown": {
                "gross_revenue": float(gross),
                "commission_deduction": float(commission),
                "tax_withheld": float(tax_impact),
                "net_margin": float(net_margin)
            },
            "currency": payload.get("currency", "BRL"),
            "reconciled": True
        }
    
    return {"status": "error", "message": f"Unknown action: {action}"}

def handle_webhook(event_type: str, payload: dict, tenant_ctx: dict) -> dict:
    """Classifies and processes incoming TikTok Shop webhooks."""
    valid_events = ["order.paid", "invoice.payment_failed", "affiliate.commission_updated"]
    
    if event_type not in valid_events:
        return {"handled": False, "reason": "unsupported_event"}

    secret = tenant_ctx.get("webhook_secret")
    if secret:
        sig = tenant_ctx.get("signature")
        if sig and sig != _calculate_hmac(payload, secret):
            return {"handled": False, "reason": "invalid_signature"}

    result = execute_action("reconcile_net_margin_after_tax", payload, tenant_ctx) if event_type == "order.paid" else {}
    
    return {
        "handled": True,
        "event_type": event_type,
        "processed_at": datetime.now(timezone.utc).isoformat(),
        "data": result
    }

def get_api_client(tenant_ctx: dict) -> Optional[dict]:
    """Factory for authenticated TikTok API configuration."""
    token = tenant_ctx.get("access_token")
    if not token:
        return None
    return {"auth": f"Bearer {token}", "base_url": "https://open-api.tiktokglobalshop.com"}