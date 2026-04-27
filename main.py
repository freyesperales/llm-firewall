import json
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel

from database import init_db, log_request, get_requests, get_stats, get_setting, set_setting
from analyzer.pii import scan_pii
from analyzer.injection import scan_injection
from analyzer.cost import count_tokens, estimate_cost
from notifier import notify_alert

app = FastAPI(title="LLM Firewall")
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"]
)

OPENAI_BASE    = "https://api.openai.com"
ANTHROPIC_BASE = "https://api.anthropic.com"

_PII_RISK = {
    "api_key": 40, "private_key": 50, "credit_card": 30,
    "ssn_us": 30, "rut_chile": 25, "curp_mexico": 25,
    "email": 15, "phone_intl": 15, "ipv4_private": 5,
}
_INJ_RISK = {
    "jailbreak": 45, "prompt_extraction": 35, "role_override": 30,
    "instruction_injection": 35, "authority_override": 25, "indirect_injection": 20,
}


@app.on_event("startup")
async def startup():
    await init_db()


@app.get("/", response_class=HTMLResponse)
async def index():
    return Path("static/index.html").read_text(encoding="utf-8")


# ── helpers ───────────────────────────────────────────────────────────────────

def _extract_openai(body: dict) -> str:
    parts = []
    for msg in body.get("messages", []):
        content = msg.get("content", "")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    parts.append(block.get("text", ""))
    return "\n".join(parts)


def _extract_anthropic(body: dict) -> str:
    parts = []
    if sys := body.get("system", ""):
        parts.append(sys)
    for msg in body.get("messages", []):
        content = msg.get("content", "")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    parts.append(block.get("text", ""))
    return "\n".join(parts)


def _risk_score(pii: list, inj: list, prompt_len: int) -> int:
    score = sum(_PII_RISK.get(f["type"], 15) for f in pii)
    score += sum(_INJ_RISK.get(f["type"], 20) for f in inj)
    if prompt_len > 10_000:
        score += 10
    return min(100, score)


# ── proxy core ────────────────────────────────────────────────────────────────

async def _proxy(provider: str, target_base: str, path: str, request: Request, extractor):
    body_bytes = await request.body()
    try:
        body = json.loads(body_bytes) if body_bytes else {}
    except Exception:
        body = {}

    prompt_text  = extractor(body)
    model        = body.get("model", "unknown")
    is_streaming = body.get("stream", False)

    pii_findings = scan_pii(prompt_text)
    inj_findings = scan_injection(prompt_text)
    risk         = _risk_score(pii_findings, inj_findings, len(prompt_text))

    strict  = await get_setting("strict_mode", False)
    blocked = strict and risk >= 80
    source_ip = request.headers.get("x-forwarded-for", request.client.host).split(",")[0].strip()

    if blocked:
        await log_request(
            provider=provider, model=model, source_ip=source_ip,
            prompt_preview=prompt_text, prompt_tokens=count_tokens(prompt_text),
            completion_tokens=0, cost_usd=0, risk_score=risk,
            pii_found=pii_findings, injection_found=inj_findings,
            blocked=True, duration_ms=0, status_code=403,
        )
        await notify_alert(provider, model, source_ip, risk, pii_findings, inj_findings)
        return JSONResponse(
            {"error": {
                "message": "Request blocked by LLM Firewall — risk score too high",
                "type": "firewall_block",
                "risk_score": risk,
            }},
            status_code=403,
        )

    fwd_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in {"host", "content-length", "transfer-encoding"}
    }

    t0 = time.monotonic()

    try:
        async with httpx.AsyncClient(timeout=120) as client:
            if is_streaming:
                pt = count_tokens(prompt_text)
                await log_request(
                    provider=provider, model=model, source_ip=source_ip,
                    prompt_preview=prompt_text, prompt_tokens=pt,
                    completion_tokens=0, cost_usd=estimate_cost(model, pt, 0),
                    risk_score=risk, pii_found=pii_findings, injection_found=inj_findings,
                    blocked=False, duration_ms=0, status_code=200,
                )
                if risk >= 40:
                    await notify_alert(provider, model, source_ip, risk, pii_findings, inj_findings)

                async def _stream():
                    async with client.stream(
                        request.method, f"{target_base}/{path}",
                        headers=fwd_headers, content=body_bytes,
                    ) as resp:
                        async for chunk in resp.aiter_bytes():
                            yield chunk

                return StreamingResponse(_stream(), media_type="text/event-stream")

            # Non-streaming: full intercept
            resp = await client.request(
                request.method, f"{target_base}/{path}",
                headers=fwd_headers, content=body_bytes,
            )
            dur = int((time.monotonic() - t0) * 1000)

            try:
                rb   = resp.json()
                usage = rb.get("usage", {})
                pt   = usage.get("prompt_tokens",     usage.get("input_tokens",  count_tokens(prompt_text)))
                ct   = usage.get("completion_tokens", usage.get("output_tokens", 0))
            except Exception:
                pt, ct = count_tokens(prompt_text), 0

            cost = estimate_cost(model, pt, ct)
            await log_request(
                provider=provider, model=model, source_ip=source_ip,
                prompt_preview=prompt_text, prompt_tokens=pt,
                completion_tokens=ct, cost_usd=cost, risk_score=risk,
                pii_found=pii_findings, injection_found=inj_findings,
                blocked=False, duration_ms=dur, status_code=resp.status_code,
            )
            if risk >= 40:
                await notify_alert(provider, model, source_ip, risk, pii_findings, inj_findings)

            return Response(
                content=resp.content,
                status_code=resp.status_code,
                media_type=resp.headers.get("content-type", "application/json"),
            )

    except Exception as exc:
        dur = int((time.monotonic() - t0) * 1000)
        await log_request(
            provider=provider, model=model, source_ip=source_ip,
            prompt_preview=prompt_text, prompt_tokens=count_tokens(prompt_text),
            completion_tokens=0, cost_usd=0, risk_score=risk,
            pii_found=pii_findings, injection_found=inj_findings,
            blocked=False, duration_ms=dur, status_code=502,
        )
        return JSONResponse({"error": str(exc)}, status_code=502)


# ── proxy routes ──────────────────────────────────────────────────────────────

@app.api_route("/proxy/openai/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
async def proxy_openai(path: str, request: Request):
    return await _proxy("OpenAI", OPENAI_BASE, path, request, _extract_openai)


@app.api_route("/proxy/anthropic/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
async def proxy_anthropic(path: str, request: Request):
    return await _proxy("Anthropic", ANTHROPIC_BASE, path, request, _extract_anthropic)


# ── API ───────────────────────────────────────────────────────────────────────

@app.get("/api/requests")
async def api_requests(limit: int = 100):
    return await get_requests(limit)


@app.get("/api/stats")
async def api_stats():
    return await get_stats()


class StrictModeBody(BaseModel):
    value: bool


@app.post("/api/settings/strict_mode")
async def api_strict_mode(body: StrictModeBody):
    await set_setting("strict_mode", body.value)
    return {"ok": True, "strict_mode": body.value}
