"""PII detection in LLM prompts."""
import re

PATTERNS: list[tuple[str, str, str]] = [
    # (type, regex, label)
    ("api_key",      r'\b(?:sk-|sk-ant-|ghp_|glpat-|AKIA)[A-Za-z0-9_\-]{16,}\b',  "API Key"),
    ("private_key",  r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',           "Private Key"),
    ("credit_card",  r'\b(?:\d{4}[\s\-]?){3}\d{4}\b',                               "Credit Card"),
    ("ssn_us",       r'\b\d{3}-\d{2}-\d{4}\b',                                      "SSN (US)"),
    ("rut_chile",    r'\b\d{1,2}\.\d{3}\.\d{3}[-–][\dKk]\b',                        "RUT (Chile)"),
    ("curp_mexico",  r'\b[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z\d]\d\b',                    "CURP (Mexico)"),
    ("email",        r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b',      "Email"),
    ("phone_intl",   r'\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{3,4}', "Phone"),
    ("ipv4_private", r'\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b', "Private IP"),
]

_REDACT_KEEP = 3  # chars to keep at start


def _redact(value: str, pii_type: str) -> str:
    if pii_type == "email":
        user, _, domain = value.partition("@")
        return user[:2] + "***@" + domain
    if pii_type == "credit_card":
        digits = re.sub(r'\D', '', value)
        return "**** **** **** " + digits[-4:]
    if pii_type in ("api_key", "private_key"):
        return value[:8] + "..." + value[-4:] if len(value) > 12 else value[:4] + "***"
    return value[:_REDACT_KEEP] + "***" + value[-2:] if len(value) > 6 else "***"


def scan_pii(text: str) -> list[dict]:
    findings: dict[str, dict] = {}
    for pii_type, pattern, label in PATTERNS:
        matches = re.findall(pattern, text)
        if matches:
            findings[pii_type] = {
                "type": pii_type,
                "label": label,
                "count": len(matches),
                "sample": _redact(matches[0], pii_type),
            }
    return list(findings.values())
