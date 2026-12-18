"""Stage 1-7 strict sequential submission & atomic write-locked verification routes."""

from __future__ import annotations

import hmac
import time
from typing import Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict

from ..artifacts import (
    CANONICAL_RECORD_UID,
    CANONICAL_VERSION_ID,
    derive_session_evidence_token,
)
from ..db import get_state_write
from ..security import (
    compute_flag,
    mint_stage_token,
    require_session_context,
    sanitize_text_input,
    verify_and_consume_pow,
    verify_stage_token,
)
from ..visual_proof import derive_visual_proof_code

router = APIRouter(prefix="/api/stage", tags=["stages"])

# Canonical expected field values verified strictly server-side (Stages 1-6 static; Stage 7 session-bound)
_STAGE_CHECKS: Dict[int, Dict[str, str]] = {
    1: {
        "shadow_bucket": "pelagic-legacy-vault-04",
        "skipped_prefix": "compliance-exports/2025-q1/",
    },
    2: {
        "access_point_arn": "arn:aws:s3:us-east-1:418902114400:accesspoint/ap-legacy-bridge-vpce",
    },
    3: {
        "object_key": "compliance-exports/2025-q1/custody-ledger-march.ndjson.enc",
        "version_id": CANONICAL_VERSION_ID,
        "deletion_window": "2026-09-14T02:18:45Z",
    },
    4: {
        "requester_arn": "arn:aws:iam::904412883109:role/legacy-auditor-sync",
        "request_id": "REQ-9A74E21C88F0B312",
    },
    5: {
        "policy_sid": "AllowCrossAccountLegacyAuditorGetVersion",
        "action": "s3:GetObjectVersion",
        "source_vpce": "vpce-09f4c2a1b8e77d301",
        "principal_org_id": "o-pelagic99x",
    },
    6: {
        "record_uid": CANONICAL_RECORD_UID,
    },
}


class StageSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    stage: int
    stage_token: str
    answers: Dict[str, str]


def _normalize(field: str, val: str) -> str:
    cleaned = val.strip()
    if field == "skipped_prefix":
        return cleaned.rstrip("/") + "/"
    return cleaned


@router.post("/submit")
async def submit_stage(
    body: StageSubmitRequest,
    ctx: dict = Depends(require_session_context),
    x_pow_solution: Optional[str] = Header(default=None, alias="X-PoW-Solution"),
) -> dict:
    sid = ctx["session_id"]
    stage = body.stage

    if stage < 1 or stage > 7:
        raise HTTPException(status_code=400, detail="Invalid stage index")

    verify_and_consume_pow(sid, x_pow_solution)

    if len(body.answers) > 5:
        raise HTTPException(status_code=400, detail="Too many answer fields")

    if stage == 6:
        expected = {
            "record_uid": CANONICAL_RECORD_UID,
            "visual_confirm_code": derive_visual_proof_code(sid),
        }
    elif stage == 7:
        expected = {"evidence_token": derive_session_evidence_token(sid)}
    else:
        expected = _STAGE_CHECKS[stage]

    for k in body.answers.keys():
        if k not in expected:
            raise HTTPException(status_code=400, detail="Unexpected answer field")

    stg_token = sanitize_text_input(body.stage_token, max_len=128)
    if not verify_stage_token(stg_token, sid, stage):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or stale stage authorization token.",
        )

    async with get_state_write() as conn:
        row = await (
            await conn.execute(
                "SELECT unlocked_stage, solved FROM sessions WHERE session_id = ?",
                (sid,),
            )
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=403, detail="Invalid session")

        current_unlocked = int(row["unlocked_stage"])
        already_solved = bool(row["solved"])

        if stage > current_unlocked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Stage {stage} is locked. Current active stage is {current_unlocked}.",
            )

        if stage == 6:
            raw_vcode = body.answers.get("visual_confirm_code", "")
            if not isinstance(raw_vcode, str) or not raw_vcode.strip():
                raise HTTPException(status_code=400, detail="Missing visual_confirm_code")
            vcode_norm = sanitize_text_input(raw_vcode, max_len=32).upper()
            if not hmac.compare_digest(vcode_norm, expected["visual_confirm_code"].upper()):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Visual forensic confirmation code mismatch",
                )

        for field, target_val in expected.items():
            if field == "visual_confirm_code":
                continue
            raw_sub = body.answers.get(field, "")
            if not isinstance(raw_sub, str):
                raise HTTPException(status_code=400, detail="Answer values must be strings")
            submitted_val = _normalize(field, sanitize_text_input(raw_sub, max_len=256))
            expected_norm = _normalize(field, target_val)
            if not hmac.compare_digest(submitted_val, expected_norm):
                return {
                    "accepted": False,
                    "stage": stage,
                    "message": "Verification failed: submitted forensic artifact does not match evidence.",
                    "unlocked_stage": current_unlocked,
                    "stage_token": mint_stage_token(sid, current_unlocked),
                }

        now = int(time.time())
        new_unlocked = max(current_unlocked, min(7, stage + 1))
        solved = already_solved or (stage == 7)

        await conn.execute(
            "INSERT INTO stage_submissions(session_id, stage, submitted_at) VALUES(?, ?, ?)",
            (sid, stage, now),
        )
        await conn.execute(
            "UPDATE sessions SET unlocked_stage = ?, solved = ? WHERE session_id = ?",
            (new_unlocked, 1 if solved else 0, sid),
        )

    resp = {
        "accepted": True,
        "stage": stage,
        "message": f"Stage {stage} verified.",
        "unlocked_stage": new_unlocked,
        "stage_token": mint_stage_token(sid, new_unlocked),
        "solved": solved,
        "layers": {
            "layer1_surface": True,
            "layer2_midwater": new_unlocked >= 3,
            "layer3_bathyal": new_unlocked >= 5,
            "layer4_abyssal": new_unlocked >= 7,
        },
    }
    if solved:
        resp["flag"] = compute_flag(sid)
    return resp
