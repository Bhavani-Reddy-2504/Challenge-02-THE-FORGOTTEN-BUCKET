"""Security helpers: HMAC tokens, single-use pagination cursors, pacing limits, flag derivation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import unicodedata
from collections import defaultdict, deque
from typing import Deque, Dict, Optional

from fastapi import Header, HTTPException, status

from .config import get_settings
from .db import get_state_read, get_state_write

# In-memory sliding window rate limiters & single-use PoW nonces (not cleared by /api/session/reset)
_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)
_QUERY_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)
_INIT_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)
_RESET_TIMESTAMPS: Dict[str, float] = {}
_USED_POW_NONCES: Dict[str, int] = {}
_MAX_TRACKED_KEYS = 10000
POW_DIFFICULTY = 4
POW_TTL_SEC = 120


def sanitize_text_input(val: str, max_len: int = 256) -> str:
    """Normalize NFKC and reject null bytes, control/zero-width chars, and oversized strings."""
    if len(val) > max_len:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Input exceeds maximum allowed length",
        )
    for ch in val:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if code < 32 or code == 127 or cat in {"Cc", "Cf"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid control or zero-width character in input",
            )
    normalized = unicodedata.normalize("NFKC", val)
    for ch in normalized:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if code < 32 or code == 127 or cat in {"Cc", "Cf"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid normalized character in input",
            )
    return normalized.strip()


def escape_like(val: str) -> str:
    """Escape SQLite LIKE wildcards (\\, %, _) for safe ESCAPE '\\' queries."""
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _hmac_hex(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def mint_workbench_token(session_id: str) -> str:
    """Create a session-bound workbench token."""
    settings = get_settings()
    nonce = secrets.token_hex(8)
    sig = _hmac_hex(settings.hmac_secret, f"wb:{session_id}:{nonce}")[:32]
    return f"{nonce}.{sig}"


def verify_workbench_token(session_id: str, token: str, expected_token: str) -> bool:
    """Verify X-Workbench-Token matches stored session token and HMAC format."""
    if not token or not expected_token or "." not in token:
        return False
    if not hmac.compare_digest(token, expected_token):
        return False
    nonce, sig = token.split(".", 1)
    settings = get_settings()
    expected_sig = _hmac_hex(settings.hmac_secret, f"wb:{session_id}:{nonce}")[:32]
    return hmac.compare_digest(sig, expected_sig)


def mint_stage_token(session_id: str, unlocked_stage: int) -> str:
    """Mint a server-signed stage progression token."""
    settings = get_settings()
    sig = _hmac_hex(settings.hmac_secret, f"stg:{session_id}:{unlocked_stage}")[:32]
    return f"s{unlocked_stage}.{sig}"


def verify_stage_token(token: Optional[str], session_id: str, min_stage: int) -> bool:
    """Verify stage token is authentic and satisfies min_stage."""
    if not token or "." not in token or not token.startswith("s"):
        return False
    prefix, sig = token.split(".", 1)
    try:
        stage_num = int(prefix[1:])
    except ValueError:
        return False
    if stage_num < min_stage or stage_num > 7:
        return False
    settings = get_settings()
    expected_sig = _hmac_hex(settings.hmac_secret, f"stg:{session_id}:{stage_num}")[:32]
    return hmac.compare_digest(sig, expected_sig)


def hash_query_params(params: dict) -> str:
    """Deterministic digest of filter parameters bound to pagination cursors."""
    canonical = json.dumps(params, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def mint_cursor(session_id: str, endpoint: str, offset: int, query_hash: str) -> str:
    """Create an opaque, single-use, HMAC-signed pagination cursor."""
    settings = get_settings()
    payload = {
        "cid": secrets.token_hex(12),
        "sid": session_id,
        "ep": endpoint,
        "off": offset,
        "qh": query_hash,
        "exp": int(time.time()) + 1800,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = _hmac_hex(settings.hmac_secret, f"cur:{b64}")[:32]
    return f"{b64}.{sig}"


async def verify_and_consume_cursor(
    cursor: str, session_id: str, endpoint: str, query_hash: str
) -> int:
    """Validate HMAC cursor, bind to session/endpoint/query, and burn single-use nonce."""
    if not cursor or "." not in cursor or len(cursor) > 512:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid pagination cursor")
    b64, sig = cursor.split(".", 1)
    settings = get_settings()
    expected_sig = _hmac_hex(settings.hmac_secret, f"cur:{b64}")[:32]
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tampered pagination cursor")

    padding = "=" * (-len(b64) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(b64 + padding).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Malformed pagination cursor") from exc

    now = int(time.time())
    if (
        payload.get("sid") != session_id
        or payload.get("ep") != endpoint
        or payload.get("qh") != query_hash
        or int(payload.get("exp", 0)) < now
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cursor scope or expiry mismatch")

    cid = str(payload.get("cid", ""))
    exp = int(payload.get("exp", 0))
    offset = int(payload.get("off", 0))
    if offset < 0:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid cursor offset")

    async with get_state_write() as conn:
        existing = await (
            await conn.execute("SELECT 1 FROM used_cursors WHERE cursor_id = ?", (cid,))
        ).fetchone()
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Pagination cursor replay detected (single-use cursor already consumed)",
            )
        await conn.execute(
            "INSERT INTO used_cursors(cursor_id, session_id, expires_at) VALUES(?, ?, ?)",
            (cid, session_id, exp),
        )
    return offset


def _prune_dict(d: dict) -> None:
    if len(d) > _MAX_TRACKED_KEYS:
        for k in list(d.keys())[: _MAX_TRACKED_KEYS // 2]:
            d.pop(k, None)


def check_rate_limit(session_id: str) -> None:
    """Enforce per-session sliding window pacing limit (429 Retry-After)."""
    _prune_dict(_RATE_BUCKETS)
    settings = get_settings()
    now = time.monotonic()
    window = float(settings.rate_limit_window_sec)
    bucket = _RATE_BUCKETS[session_id]
    while bucket and (now - bucket[0]) > window:
        bucket.popleft()
    if len(bucket) >= settings.rate_limit_requests:
        retry_after = max(1, int(window - (now - bucket[0])) + 1)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Pacing threshold exceeded. Slow down forensic queries.",
            headers={"Retry-After": str(retry_after)},
        )
    bucket.append(now)


def check_query_rate_limit(session_id: str) -> None:
    """Enforce tight per-session pacing on evidence list/query routes (15 per 30s)."""
    _prune_dict(_QUERY_BUCKETS)
    settings = get_settings()
    now = time.monotonic()
    window = float(settings.query_rate_limit_window_sec)
    bucket = _QUERY_BUCKETS[session_id]
    while bucket and (now - bucket[0]) > window:
        bucket.popleft()
    if len(bucket) >= settings.query_rate_limit_requests:
        retry_after = max(1, int(window - (now - bucket[0])) + 1)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Evidence query pacing limit exceeded (max 15 queries / 30s).",
            headers={"Retry-After": str(retry_after)},
        )
    bucket.append(now)


def check_init_rate_limit(client_ip: str) -> None:
    """Limit new session creation per client IP to prevent session-table DoS."""
    _prune_dict(_INIT_BUCKETS)
    now = time.monotonic()
    window = 60.0
    bucket = _INIT_BUCKETS[client_ip]
    while bucket and (now - bucket[0]) > window:
        bucket.popleft()
    if len(bucket) >= 25:
        retry_after = max(1, int(window - (now - bucket[0])) + 1)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many session initializations from this source.",
            headers={"Retry-After": str(retry_after)},
        )
    bucket.append(now)


def check_reset_cooldown(session_id: str, db_last_reset: int) -> int:
    """Check cooldown-preserving reset timer against both DB and in-memory record."""
    settings = get_settings()
    now_wall = int(time.time())
    mem_last = _RESET_TIMESTAMPS.get(session_id, 0.0)
    elapsed_db = now_wall - db_last_reset
    elapsed_mem = time.monotonic() - mem_last if mem_last else settings.reset_cooldown_sec + 1
    remaining = max(
        0,
        settings.reset_cooldown_sec - int(min(elapsed_db, elapsed_mem)),
    )
    return remaining


def mark_reset_timestamp(session_id: str) -> None:
    """Record reset timestamp in memory so pacing/cooldown survives resets."""
    _prune_dict(_RESET_TIMESTAMPS)
    _RESET_TIMESTAMPS[session_id] = time.monotonic()


def mint_pow_challenge(session_id: str) -> dict:
    """Issue a short-lived, single-use HMAC-signed Hashcash PoW challenge (zero DB writes)."""
    settings = get_settings()
    cid = secrets.token_hex(10)
    exp = int(time.time()) + POW_TTL_SEC
    sig = _hmac_hex(settings.hmac_secret, f"pow:{session_id}:{cid}:{exp}")[:24]
    nonce = f"{cid}.{exp}.{sig}"
    return {"nonce": nonce, "difficulty": POW_DIFFICULTY, "expires_in": POW_TTL_SEC}


def verify_and_consume_pow(session_id: str, solution_header: Optional[str]) -> None:
    """Validate single-use X-PoW-Solution ('nonce:counter') against SHA256(sid:nonce:counter)."""
    if not solution_header or ":" not in solution_header or len(solution_header) > 160:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or malformed X-PoW-Solution header",
        )
    try:
        cleaned = sanitize_text_input(solution_header, max_len=160)
    except HTTPException as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Malformed X-PoW-Solution header",
        ) from exc
    nonce, counter = cleaned.split(":", 1)
    parts = nonce.split(".")
    if len(parts) != 3 or not counter.isdigit() or len(counter) > 16:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid PoW nonce or counter format")

    cid, exp_str, sig = parts
    try:
        exp = int(exp_str)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Malformed PoW expiry") from exc

    now = int(time.time())
    if exp < now:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Expired PoW challenge")

    settings = get_settings()
    expected_sig = _hmac_hex(settings.hmac_secret, f"pow:{session_id}:{cid}:{exp}")[:24]
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid PoW challenge signature")

    # Prune expired PoW nonces and reject replays
    if len(_USED_POW_NONCES) > _MAX_TRACKED_KEYS:
        expired_keys = [k for k, v in _USED_POW_NONCES.items() if v < now]
        for k in expired_keys:
            _USED_POW_NONCES.pop(k, None)
        if len(_USED_POW_NONCES) > _MAX_TRACKED_KEYS:
            for k in list(_USED_POW_NONCES.keys())[: _MAX_TRACKED_KEYS // 2]:
                _USED_POW_NONCES.pop(k, None)

    if cid in _USED_POW_NONCES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="PoW solution replay rejected (single-use nonce)",
        )

    digest = hashlib.sha256(f"{session_id}:{nonce}:{counter}".encode("utf-8")).hexdigest()
    if not digest.startswith("0" * POW_DIFFICULTY):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient PoW difficulty",
        )

    _USED_POW_NONCES[cid] = exp


def compute_flag(session_id: str) -> str:
    """Compute final flag honoring CHALLENGE_FLAG override, FLAG_PREFIX, and FLAG_MODE."""
    settings = get_settings()
    if settings.challenge_flag:
        return settings.challenge_flag
    if settings.flag_mode == "per_session":
        tag = _hmac_hex(settings.instance_secret, f"pelagic:session:{session_id}")[:16]
    else:
        tag = _hmac_hex(settings.instance_secret, "pelagic:instance:forgotten_bucket")[:16]
    return f"{settings.flag_prefix}{{pelagic_drowned_vault_{tag}}}"


async def require_session_context(
    x_session_id: Optional[str] = Header(default=None, alias="X-Session-Id"),
    x_workbench_token: Optional[str] = Header(default=None, alias="X-Workbench-Token"),
    x_stage_token: Optional[str] = Header(default=None, alias="X-Stage-Token"),
) -> dict:
    """Read-only session validation dependency (zero SQLite writes)."""
    if not x_session_id or not x_workbench_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing X-Session-Id or X-Workbench-Token header",
        )
    sid = sanitize_text_input(x_session_id, max_len=64)
    wb_tok = sanitize_text_input(x_workbench_token, max_len=128)
    stg_tok = sanitize_text_input(x_stage_token, max_len=128) if x_stage_token else None

    check_rate_limit(sid)
    async with get_state_read() as conn:
        row = await (
            await conn.execute(
                "SELECT session_id, workbench_token, unlocked_stage, solved, last_reset_at "
                "FROM sessions WHERE session_id = ?",
                (sid,),
            )
        ).fetchone()
    if row is None or not verify_workbench_token(sid, wb_tok, row["workbench_token"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or expired workbench session token",
        )
    unlocked_stage = int(row["unlocked_stage"])
    if stg_tok is not None and not verify_stage_token(stg_tok, sid, 1):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid X-Stage-Token")
    return {
        "session_id": row["session_id"],
        "unlocked_stage": unlocked_stage,
        "solved": bool(row["solved"]),
        "last_reset_at": int(row["last_reset_at"]),
        "stage_token": stg_tok,
    }
