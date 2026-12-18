"""Layer 1-4 forensic tool endpoints with strict gating, 15/30s query pacing, and single-use cursors."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from ..artifacts import build_session_artifacts, list_session_artifact_metadata
from ..config import get_settings
from ..db import get_evidence_db
from ..policy_engine import evaluate_s3_access, parse_policy_json
from ..security import (
    check_query_rate_limit,
    escape_like,
    hash_query_params,
    mint_cursor,
    require_session_context,
    sanitize_text_input,
    verify_and_consume_cursor,
    verify_and_consume_pow,
    verify_stage_token,
)
from ..visual_proof import render_visual_proof_png

router = APIRouter(prefix="/api", tags=["layers"])


def _enforce_layer(ctx: dict, min_stage: int) -> None:
    if ctx["unlocked_stage"] < min_stage:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Depth layer locked. Complete stage {min_stage - 1} first.",
        )
    if min_stage >= 3:
        stg_tok = ctx.get("stage_token")
        if not verify_stage_token(stg_tok, ctx["session_id"], min_stage):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing or invalid X-Stage-Token for this depth layer.",
            )


def _clamp_page_size(requested: int) -> int:
    limit = get_settings().max_page_size
    return max(1, min(requested, limit))


# -------------------- LAYER 1 (0m Surface) --------------------


class BucketQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket_name: str = ""
    page_size: int = Field(default=15, ge=1, le=20)
    cursor: Optional[str] = None


class ManifestQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket_name: str = ""
    status_filter: str = ""
    page_size: int = Field(default=15, ge=1, le=20)
    cursor: Optional[str] = None


@router.post("/layer1/buckets")
async def list_buckets(body: BucketQuery = BucketQuery(), ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 1)
    check_query_rate_limit(ctx["session_id"])
    page_size = _clamp_page_size(body.page_size)
    bucket_q = sanitize_text_input(body.bucket_name)
    qhash = hash_query_params({"bucket_name": bucket_q})
    offset = 0
    if body.cursor:
        offset = await verify_and_consume_cursor(body.cursor, ctx["session_id"], "l1_buckets", qhash)

    where = "WHERE bucket_name LIKE ? ESCAPE '\\'" if bucket_q else ""
    params = (f"%{escape_like(bucket_q)}%",) if bucket_q else ()
    async with get_evidence_db() as conn:
        rows = await (
            await conn.execute(
                f"SELECT bucket_name, region, migration_status, object_ownership, notes "
                f"FROM buckets {where} ORDER BY bucket_name LIMIT ? OFFSET ?",
                (*params, page_size + 1, offset),
            )
        ).fetchall()

    items = [dict(r) for r in rows[:page_size]]
    next_cursor = (
        mint_cursor(ctx["session_id"], "l1_buckets", offset + page_size, qhash)
        if len(rows) > page_size
        else None
    )
    return {"buckets": items, "next_cursor": next_cursor, "page_size": page_size}


@router.post("/layer1/manifests")
async def query_manifests(body: ManifestQuery, ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 1)
    check_query_rate_limit(ctx["session_id"])
    page_size = _clamp_page_size(body.page_size)
    bucket_q = sanitize_text_input(body.bucket_name)
    status_q = sanitize_text_input(body.status_filter)
    qhash = hash_query_params({"bucket_name": bucket_q, "status_filter": status_q})
    offset = 0
    if body.cursor:
        offset = await verify_and_consume_cursor(body.cursor, ctx["session_id"], "l1_manifests", qhash)

    clauses = []
    params: list = []
    if bucket_q:
        clauses.append("bucket_name LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(bucket_q)}%")
    if status_q:
        clauses.append("status LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(status_q)}%")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    async with get_evidence_db() as conn:
        rows = await (
            await conn.execute(
                f"SELECT id, batch_id, source_format, bucket_name, prefix, status, expected_objects, "
                f"migrated_objects, checksum_status, notes FROM migration_manifests {where} "
                f"ORDER BY id ASC LIMIT ? OFFSET ?",
                (*params, page_size + 1, offset),
            )
        ).fetchall()

    items = [dict(r) for r in rows[:page_size]]
    next_cursor = (
        mint_cursor(ctx["session_id"], "l1_manifests", offset + page_size, qhash)
        if len(rows) > page_size
        else None
    )
    return {"items": items, "next_cursor": next_cursor, "page_size": page_size}


class TopologyQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket_name: str = ""
    page_size: int = Field(default=15, ge=1, le=20)
    cursor: Optional[str] = None


@router.post("/layer1/topology")
async def list_topology(body: TopologyQuery = TopologyQuery(), ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 1)
    check_query_rate_limit(ctx["session_id"])
    page_size = _clamp_page_size(body.page_size)
    bucket_q = sanitize_text_input(body.bucket_name)
    qhash = hash_query_params({"bucket_name": bucket_q})
    offset = 0
    if body.cursor:
        offset = await verify_and_consume_cursor(body.cursor, ctx["session_id"], "l1_topology", qhash)

    where = "WHERE bucket_name LIKE ? ESCAPE '\\'" if bucket_q else ""
    params = (f"%{escape_like(bucket_q)}%",) if bucket_q else ()
    async with get_evidence_db() as conn:
        rows = await (
            await conn.execute(
                f"SELECT ap_arn, ap_name, bucket_name, vpc_id, vpce_id, network_origin, "
                f"kms_key_id, replication_target, lifecycle_state, notes "
                f"FROM replication_kms_access_points {where} ORDER BY ap_name LIMIT ? OFFSET ?",
                (*params, page_size + 1, offset),
            )
        ).fetchall()

    items = [dict(r) for r in rows[:page_size]]
    next_cursor = (
        mint_cursor(ctx["session_id"], "l1_topology", offset + page_size, qhash)
        if len(rows) > page_size
        else None
    )
    return {"access_points": items, "next_cursor": next_cursor, "page_size": page_size}


# -------------------- LAYER 2 (-1400m Mid-Water Vault) --------------------


class VersionQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket_name: str = ""
    object_key: str = ""
    include_delete_markers: bool = True
    page_size: int = Field(default=15, ge=1, le=20)
    cursor: Optional[str] = None


@router.post("/layer2/versions")
async def query_versions(body: VersionQuery, ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 3)
    check_query_rate_limit(ctx["session_id"])
    page_size = _clamp_page_size(body.page_size)
    bucket_q = sanitize_text_input(body.bucket_name)
    obj_q = sanitize_text_input(body.object_key)
    if not bucket_q:
        return {"items": [], "next_cursor": None, "page_size": page_size}

    qhash = hash_query_params(
        {
            "bucket_name": bucket_q,
            "object_key": obj_q,
            "include_delete_markers": body.include_delete_markers,
        }
    )
    offset = 0
    if body.cursor:
        offset = await verify_and_consume_cursor(body.cursor, ctx["session_id"], "l2_versions", qhash)

    clauses = ["bucket_name = ?"]
    params: list = [bucket_q]
    if obj_q:
        clauses.append("object_key LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(obj_q)}%")
    if not body.include_delete_markers:
        clauses.append("is_delete_marker = 0")
    where = " AND ".join(clauses)

    async with get_evidence_db() as conn:
        rows = await (
            await conn.execute(
                f"SELECT id, bucket_name, object_key, version_id, is_latest, is_delete_marker, "
                f"etag, size_bytes, last_modified, storage_class, anomaly_note "
                f"FROM object_versions WHERE {where} ORDER BY last_modified DESC, id DESC LIMIT ? OFFSET ?",
                (*params, page_size + 1, offset),
            )
        ).fetchall()

    items = [dict(r) for r in rows[:page_size]]
    next_cursor = (
        mint_cursor(ctx["session_id"], "l2_versions", offset + page_size, qhash)
        if len(rows) > page_size
        else None
    )
    return {"items": items, "next_cursor": next_cursor, "page_size": page_size}


class LogQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket_name: str = ""
    requester_arn: str = ""
    operation: str = ""
    object_key: str = ""
    start_ts: str = ""
    end_ts: str = ""
    http_status: Optional[int] = None
    page_size: int = Field(default=20, ge=1, le=20)
    cursor: Optional[str] = None


@router.post("/layer2/logs")
async def query_access_logs(body: LogQuery, ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 3)
    check_query_rate_limit(ctx["session_id"])
    page_size = _clamp_page_size(body.page_size)
    bucket_q = sanitize_text_input(body.bucket_name)
    req_q = sanitize_text_input(body.requester_arn)
    op_q = sanitize_text_input(body.operation)
    obj_q = sanitize_text_input(body.object_key)
    start_q = sanitize_text_input(body.start_ts)
    end_q = sanitize_text_input(body.end_ts)
    qhash = hash_query_params(
        {
            "bucket_name": bucket_q,
            "requester_arn": req_q,
            "operation": op_q,
            "object_key": obj_q,
            "start_ts": start_q,
            "end_ts": end_q,
            "http_status": body.http_status,
        }
    )
    offset = 0
    if body.cursor:
        offset = await verify_and_consume_cursor(body.cursor, ctx["session_id"], "l2_logs", qhash)

    clauses = []
    params: list = []
    if bucket_q:
        clauses.append("bucket_name = ?")
        params.append(bucket_q)
    if req_q:
        clauses.append("requester_arn LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(req_q)}%")
    if op_q:
        clauses.append("operation LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(op_q)}%")
    if obj_q:
        clauses.append("object_key LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(obj_q)}%")
    if start_q:
        clauses.append("timestamp >= ?")
        params.append(start_q)
    if end_q:
        clauses.append("timestamp <= ?")
        params.append(end_q)
    if body.http_status is not None:
        clauses.append("http_status = ?")
        params.append(body.http_status)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    async with get_evidence_db() as conn:
        rows = await (
            await conn.execute(
                f"SELECT id, request_id, timestamp, bucket_name, requester_arn, operation, "
                f"object_key, version_id, http_status, error_code, bytes_sent, vpce_id, access_point "
                f"FROM access_logs {where} ORDER BY timestamp ASC, id ASC LIMIT ? OFFSET ?",
                (*params, page_size + 1, offset),
            )
        ).fetchall()

    items = [dict(r) for r in rows[:page_size]]
    next_cursor = (
        mint_cursor(ctx["session_id"], "l2_logs", offset + page_size, qhash)
        if len(rows) > page_size
        else None
    )
    return {"items": items, "next_cursor": next_cursor, "page_size": page_size}


# -------------------- LAYER 3 (-2600m Bathyal Relay) --------------------


class PolicyFetchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket_name: str = ""


@router.post("/layer3/policies")
async def get_bucket_policies(body: PolicyFetchRequest, ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 5)
    check_query_rate_limit(ctx["session_id"])
    bucket_q = sanitize_text_input(body.bucket_name)
    if not bucket_q:
        raise HTTPException(status_code=400, detail="bucket_name is required")
    async with get_evidence_db() as conn:
        bucket = await (
            await conn.execute(
                "SELECT bucket_name, object_ownership, bpa_json, bucket_policy_json "
                "FROM buckets WHERE bucket_name = ?",
                (bucket_q,),
            )
        ).fetchone()
        if bucket is None:
            raise HTTPException(status_code=404, detail="Bucket not found")
        aps = await (
            await conn.execute(
                "SELECT ap_arn, ap_name, vpc_id, vpce_id, network_origin, lifecycle_state, ap_policy_json "
                "FROM replication_kms_access_points WHERE bucket_name = ?",
                (bucket_q,),
            )
        ).fetchall()

    return {
        "bucket_name": bucket["bucket_name"],
        "object_ownership": bucket["object_ownership"],
        "block_public_access": json.loads(bucket["bpa_json"]),
        "bucket_policy": json.loads(bucket["bucket_policy_json"]),
        "access_points": [
            {
                "ap_arn": r["ap_arn"],
                "ap_name": r["ap_name"],
                "vpc_id": r["vpc_id"],
                "vpce_id": r["vpce_id"],
                "network_origin": r["network_origin"],
                "lifecycle_state": r["lifecycle_state"],
                "ap_policy": json.loads(r["ap_policy_json"]),
            }
            for r in aps
        ],
    }


class PolicyEvalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucket_name: str
    object_key: str
    principal_arn: str
    action: str
    via_access_point: Optional[str] = None
    source_vpce: str = ""
    principal_org_id: str = ""
    acl_header: str = "private"


@router.post("/layer3/evaluate")
async def evaluate_policy_endpoint(body: PolicyEvalRequest, ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 5)
    check_query_rate_limit(ctx["session_id"])
    bucket_q = sanitize_text_input(body.bucket_name)
    obj_q = sanitize_text_input(body.object_key)
    principal_q = sanitize_text_input(body.principal_arn)
    action_q = sanitize_text_input(body.action)
    via_ap_q = sanitize_text_input(body.via_access_point) if body.via_access_point else None
    vpce_q = sanitize_text_input(body.source_vpce)
    org_q = sanitize_text_input(body.principal_org_id)
    acl_q = sanitize_text_input(body.acl_header)

    async with get_evidence_db() as conn:
        bucket = await (
            await conn.execute(
                "SELECT bucket_name, object_ownership, bpa_json, bucket_policy_json "
                "FROM buckets WHERE bucket_name = ?",
                (bucket_q,),
            )
        ).fetchone()
        if bucket is None:
            raise HTTPException(status_code=404, detail="Bucket not found")

        ap_row = None
        if via_ap_q:
            ap_row = await (
                await conn.execute(
                    "SELECT ap_arn, network_origin, vpc_id, ap_policy_json "
                    "FROM replication_kms_access_points WHERE ap_arn = ? AND bucket_name = ?",
                    (via_ap_q, bucket_q),
                )
            ).fetchone()

    return evaluate_s3_access(
        bucket_name=bucket["bucket_name"],
        object_key=obj_q,
        principal_arn=principal_q,
        action=action_q,
        via_access_point=via_ap_q,
        source_vpce=vpce_q,
        principal_org_id=org_q,
        acl_header=acl_q,
        bpa_config=parse_policy_json(bucket["bpa_json"]),
        object_ownership=bucket["object_ownership"],
        bucket_policy=parse_policy_json(bucket["bucket_policy_json"]),
        ap_policy=parse_policy_json(ap_row["ap_policy_json"]) if ap_row else None,
        ap_network_origin=ap_row["network_origin"] if ap_row else None,
        ap_vpc_id=ap_row["vpc_id"] if ap_row else None,
    )


class AuditRecordQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    access_point: str = ""
    request_id: str = ""
    version_id: str = ""
    page_size: int = Field(default=15, ge=1, le=20)
    cursor: Optional[str] = None


@router.post("/layer3/records")
async def query_audit_records(body: AuditRecordQuery, ctx: dict = Depends(require_session_context)) -> dict:
    _enforce_layer(ctx, 5)
    check_query_rate_limit(ctx["session_id"])
    page_size = _clamp_page_size(body.page_size)
    ap_q = sanitize_text_input(body.access_point)
    req_q = sanitize_text_input(body.request_id)
    vid_q = sanitize_text_input(body.version_id)
    qhash = hash_query_params(
        {
            "access_point": ap_q,
            "request_id": req_q,
            "version_id": vid_q,
        }
    )
    offset = 0
    if body.cursor:
        offset = await verify_and_consume_cursor(body.cursor, ctx["session_id"], "l3_records", qhash)

    clauses = []
    params: list = []
    if ap_q:
        clauses.append("access_point LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(ap_q)}%")
    if req_q:
        clauses.append("request_id LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(req_q)}%")
    if vid_q:
        clauses.append("version_id LIKE ? ESCAPE '\\'")
        params.append(f"%{escape_like(vid_q)}%")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    async with get_evidence_db() as conn:
        rows = await (
            await conn.execute(
                f"SELECT record_uid, bucket_name, object_key, version_id, request_id, "
                f"access_point, requester_arn, classification, accessed_at, notes "
                f"FROM audit_records {where} ORDER BY accessed_at DESC LIMIT ? OFFSET ?",
                (*params, page_size + 1, offset),
            )
        ).fetchall()

    items = [dict(r) for r in rows[:page_size]]
    next_cursor = (
        mint_cursor(ctx["session_id"], "l3_records", offset + page_size, qhash)
        if len(rows) > page_size
        else None
    )
    return {"items": items, "next_cursor": next_cursor, "page_size": page_size}


@router.get("/layer3/visual-proof")
async def get_visual_proof(ctx: dict = Depends(require_session_context)) -> Response:
    """Strictly read-only noisy PNG visual checkpoint required to unlock Layer 4."""
    _enforce_layer(ctx, 5)
    png_bytes = render_visual_proof_png(ctx["session_id"])
    return Response(content=png_bytes, media_type="image/png")


# -------------------- LAYER 4 (-3800m Abyssal Cold Archive) --------------------


ALLOWED_ARTIFACTS = {
    "archive.tar.gz",
    "part-0001.bin",
    "part-0002.bin",
    "part-0003.bin",
    "part-0004.bin",
    "decoy-0009.bin",
    "decoy-0010.bin",
}


@router.get("/layer4/artifacts")
async def get_artifacts_list(ctx: dict = Depends(require_session_context)) -> dict:
    """Strictly read-only listing of session-bound Stage 7 artifacts (zero DB writes)."""
    _enforce_layer(ctx, 7)
    check_query_rate_limit(ctx["session_id"])
    return list_session_artifact_metadata(ctx["session_id"])


@router.get("/layer4/download/{filename}")
@router.get("/layer4/artifact/{filename}")
async def download_artifact(
    filename: str,
    ctx: dict = Depends(require_session_context),
    x_pow_solution: Optional[str] = Header(default=None, alias="X-PoW-Solution"),
) -> Response:
    """Strictly read-only PoW-gated download of session-bound Stage 7 artifact."""
    _enforce_layer(ctx, 7)
    verify_and_consume_pow(ctx["session_id"], x_pow_solution)
    if filename not in ALLOWED_ARTIFACTS:
        raise HTTPException(status_code=404, detail="Artifact not found")
    blobs = build_session_artifacts(ctx["session_id"])
    media = "application/gzip" if filename.endswith(".tar.gz") else "application/octet-stream"
    return Response(
        content=blobs[filename],
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
