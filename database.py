import json
import aiosqlite
from datetime import datetime, timezone

DB = "firewall.db"


async def init_db():
    async with aiosqlite.connect(DB) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS requests (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp        TEXT    NOT NULL,
                provider         TEXT    NOT NULL,
                model            TEXT    NOT NULL,
                source_ip        TEXT,
                prompt_preview   TEXT,
                prompt_tokens    INTEGER DEFAULT 0,
                completion_tokens INTEGER DEFAULT 0,
                cost_usd         REAL    DEFAULT 0,
                risk_score       INTEGER DEFAULT 0,
                pii_found        TEXT    DEFAULT '[]',
                injection_found  TEXT    DEFAULT '[]',
                blocked          INTEGER DEFAULT 0,
                duration_ms      INTEGER DEFAULT 0,
                status_code      INTEGER DEFAULT 200
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        await db.execute("INSERT OR IGNORE INTO settings VALUES ('strict_mode', 'false')")
        await db.commit()


async def log_request(
    provider: str, model: str, source_ip: str, prompt_preview: str,
    prompt_tokens: int, completion_tokens: int, cost_usd: float,
    risk_score: int, pii_found: list, injection_found: list,
    blocked: bool, duration_ms: int, status_code: int,
):
    async with aiosqlite.connect(DB) as db:
        await db.execute(
            """INSERT INTO requests
               (timestamp, provider, model, source_ip, prompt_preview,
                prompt_tokens, completion_tokens, cost_usd, risk_score,
                pii_found, injection_found, blocked, duration_ms, status_code)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                datetime.now(timezone.utc).isoformat(),
                provider, model, source_ip, prompt_preview[:500],
                prompt_tokens, completion_tokens, cost_usd, risk_score,
                json.dumps(pii_found), json.dumps(injection_found),
                int(blocked), duration_ms, status_code,
            ),
        )
        await db.commit()


async def get_requests(limit: int = 100) -> list[dict]:
    async with aiosqlite.connect(DB) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM requests ORDER BY id DESC LIMIT ?", (limit,)
        ) as cur:
            rows = await cur.fetchall()
    result = []
    for row in rows:
        r = dict(row)
        r["pii_found"]       = json.loads(r["pii_found"])
        r["injection_found"] = json.loads(r["injection_found"])
        result.append(r)
    return result


async def get_stats() -> dict:
    today = datetime.now(timezone.utc).date().isoformat()
    async with aiosqlite.connect(DB) as db:
        async def scalar(sql, *args):
            async with db.execute(sql, args) as c:
                row = await c.fetchone()
                return row[0] if row else 0

        total    = await scalar("SELECT COUNT(*) FROM requests")
        blocked  = await scalar("SELECT COUNT(*) FROM requests WHERE blocked=1")
        pii_ct   = await scalar("SELECT COUNT(*) FROM requests WHERE pii_found != '[]'")
        inj_ct   = await scalar("SELECT COUNT(*) FROM requests WHERE injection_found != '[]'")
        cost_day = await scalar(
            "SELECT COALESCE(SUM(cost_usd),0) FROM requests WHERE timestamp LIKE ?",
            f"{today}%",
        )
        async with db.execute("SELECT value FROM settings WHERE key='strict_mode'") as c:
            row = await c.fetchone()
            strict = (row[0] == "true") if row else False

    return {
        "total_requests":     total,
        "blocked":            blocked,
        "pii_detected":       pii_ct,
        "injections_detected": inj_ct,
        "cost_today":         round(cost_day, 6),
        "strict_mode":        strict,
    }


async def get_setting(key: str, default=None):
    async with aiosqlite.connect(DB) as db:
        async with db.execute("SELECT value FROM settings WHERE key=?", (key,)) as c:
            row = await c.fetchone()
    if not row:
        return default
    val = row[0]
    if val == "true":  return True
    if val == "false": return False
    return val


async def set_setting(key: str, value):
    stored = str(value).lower() if isinstance(value, bool) else str(value)
    async with aiosqlite.connect(DB) as db:
        await db.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (key, stored)
        )
        await db.commit()
