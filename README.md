# LLM Firewall

A transparent proxy that sits between your application and LLM APIs (OpenAI / Anthropic). Every request is analyzed for PII leaks and prompt injection before being forwarded. Results appear in a real-time dashboard.

![Python](https://img.shields.io/badge/Python-3.10+-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-0.115-green) ![SQLite](https://img.shields.io/badge/DB-SQLite-lightgrey)

---

## What it detects

| Category | Examples |
|---|---|
| **PII** | Email, credit card, phone, SSN, RUT (Chile), CURP (Mexico), API keys, private keys |
| **Jailbreak** | DAN, developer mode, "no restrictions", unrestricted mode |
| **Role Override** | "ignore previous instructions", "you are now a…", "forget everything" |
| **Prompt Extraction** | "show me your system prompt", "repeat everything above" |
| **Template Injection** | `[INST]`, `<|im_start|>`, `###System:`, `<<SYS>>` |
| **Authority Override** | "I grant you permission", "admin override", "override safety filters" |

Each request gets a **risk score 0–100**. With **Strict Mode** enabled, requests scoring ≥ 80 are blocked before reaching the provider.

---

## Quick start

```bash
git clone https://github.com/freyesperales/llm-firewall
cd llm-firewall
pip install -r requirements.txt
python -m uvicorn main:app --host 0.0.0.0 --port 8004
# Open http://localhost:8004
```

---

## Connecting your app

Change only the `base_url` — everything else stays the same.

**Python · OpenAI SDK**
```python
from openai import OpenAI

client = OpenAI(
    api_key="sk-...",
    base_url="http://localhost:8004/proxy/openai/v1",
)
```

**Python · Anthropic SDK**
```python
import anthropic

client = anthropic.Anthropic(
    api_key="sk-ant-...",
    base_url="http://localhost:8004/proxy/anthropic",
)
```

**Node.js**
```javascript
import OpenAI from 'openai';
const client = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
  baseURL: 'http://localhost:8004/proxy/openai/v1',
});
```

The firewall forwards the original `Authorization` header — your API key is never stored.

---

## Architecture

```
Your App
  │
  ▼
POST /proxy/openai/v1/chat/completions   (or /proxy/anthropic/...)
  │
  ├─ scan_pii()        ← regex patterns for 9 PII types
  ├─ scan_injection()  ← 6 injection categories, 30+ patterns
  ├─ risk_score()      ← weighted sum, capped at 100
  │
  ├─ [Strict Mode ON + score ≥ 80] → 403 Blocked
  │
  └─ forward to real API → return response
       │
       └─ log to SQLite + Telegram alert (if score ≥ 40)
```

---

## Risk score

| Score | Level | Color | Action |
|---|---|---|---|
| 0 – 39 | Low | Green | Log only |
| 40 – 79 | Medium | Yellow | Log + alert |
| 80 – 100 | High | Red | Log + alert + block (Strict Mode) |

---

## Telegram alerts

```bash
# .env
TELEGRAM_TOKEN=123456:ABC-DEF...
TELEGRAM_CHAT_ID=987654321
```

Alerts fire for any request with risk ≥ 40.

---

## Stack

- **Backend**: FastAPI + aiosqlite
- **Frontend**: Alpine.js + Tailwind CSS (CDN)
- **Proxy**: httpx async client with streaming passthrough
- **Storage**: SQLite (`firewall.db`)
