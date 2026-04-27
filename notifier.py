"""Telegram alerts when a risky request is detected."""
import os
import httpx

TELEGRAM_TOKEN   = os.getenv("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")


async def notify_alert(
    provider: str, model: str, source_ip: str,
    risk_score: int, pii_findings: list, injection_findings: list,
):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return

    emoji  = "🔴" if risk_score >= 80 else "🟡"
    pii    = ", ".join(f["label"] for f in pii_findings)  or "none"
    inject = ", ".join(f["label"] for f in injection_findings) or "none"

    text = (
        f"{emoji} *LLM Firewall Alert*\n"
        f"Provider: `{provider}` | Model: `{model}`\n"
        f"Source IP: `{source_ip}`\n"
        f"Risk Score: *{risk_score}/100*\n"
        f"PII detected: `{pii}`\n"
        f"Injection: `{inject}`"
    )
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(
                f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
                json={"chat_id": TELEGRAM_CHAT_ID, "text": text, "parse_mode": "Markdown"},
            )
    except Exception:
        pass
