"""Offline S3 Bucket Policy / Access Point / BPA / ACL conflict evaluator."""

from __future__ import annotations

import fnmatch
import json
from typing import Any, Dict, List, Optional


def _matches_pattern(value: str, pattern: str | List[str]) -> bool:
    patterns = pattern if isinstance(pattern, list) else [pattern]
    for pat in patterns:
        if pat == "*" or fnmatch.fnmatchcase(value, pat):
            return True
    return False


def _eval_conditions(cond: Dict[str, Any], ctx: Dict[str, str]) -> bool:
    if not cond:
        return True
    for op, kvs in cond.items():
        if op == "StringEquals":
            for key, expected in kvs.items():
                actual = ctx.get(key, "")
                if isinstance(expected, list):
                    if actual not in expected:
                        return False
                elif actual != expected:
                    return False
        elif op == "StringNotEquals":
            for key, expected in kvs.items():
                actual = ctx.get(key, "")
                if actual == expected:
                    return False
        elif op == "StringLike":
            for key, expected in kvs.items():
                actual = ctx.get(key, "")
                if not _matches_pattern(actual, expected):
                    return False
    return True


def _eval_policy_doc(
    doc: Dict[str, Any],
    principal: str,
    action: str,
    resource: str,
    ctx: Dict[str, str],
) -> Dict[str, Any]:
    explicit_deny: List[str] = []
    explicit_allow: List[str] = []
    trace: List[Dict[str, Any]] = []

    for idx, stmt in enumerate(doc.get("Statement", [])):
        sid = stmt.get("Sid", f"Statement_{idx}")
        effect = stmt.get("Effect", "Deny")
        stmt_principal = stmt.get("Principal", "*")
        if isinstance(stmt_principal, dict):
            stmt_principal = stmt_principal.get("AWS", "*")

        p_match = _matches_pattern(principal, stmt_principal)
        a_match = _matches_pattern(action, stmt.get("Action", []))
        r_match = _matches_pattern(resource, stmt.get("Resource", []))
        c_match = _eval_conditions(stmt.get("Condition", {}), ctx)
        matched = p_match and a_match and r_match and c_match

        trace.append(
            {
                "sid": sid,
                "effect": effect,
                "matched": matched,
                "details": {
                    "principal": p_match,
                    "action": a_match,
                    "resource": r_match,
                    "condition": c_match,
                },
            }
        )
        if matched:
            if effect == "Deny":
                explicit_deny.append(sid)
            elif effect == "Allow":
                explicit_allow.append(sid)

    return {
        "explicit_deny": explicit_deny,
        "explicit_allow": explicit_allow,
        "trace": trace,
    }


def evaluate_s3_access(
    *,
    bucket_name: str,
    object_key: str,
    principal_arn: str,
    action: str,
    via_access_point: Optional[str],
    source_vpce: str,
    principal_org_id: str,
    acl_header: str,
    bpa_config: Dict[str, bool],
    object_ownership: str,
    bucket_policy: Dict[str, Any],
    ap_policy: Optional[Dict[str, Any]],
    ap_network_origin: Optional[str],
    ap_vpc_id: Optional[str],
) -> Dict[str, Any]:
    """Simulate S3 authorization evaluating BPA, Object Ownership ACLs, Bucket Policy, and Access Point."""
    ctx = {
        "aws:SourceVpce": source_vpce.strip(),
        "aws:PrincipalOrgID": principal_org_id.strip(),
        "s3:DataAccessPointArn": (via_access_point or "").strip(),
    }

    # 1. Block Public Access (BPA) evaluation
    is_anonymous = principal_arn.strip() in {"*", "anonymous", ""}
    bpa_blocked = False
    bpa_notes: List[str] = []
    if is_anonymous and (bpa_config.get("RestrictPublicBuckets") or bpa_config.get("BlockPublicPolicy")):
        bpa_blocked = True
        bpa_notes.append("BPA RestrictPublicBuckets/BlockPublicPolicy blocks anonymous/public principal.")
    elif via_access_point:
        bpa_notes.append(
            "BPA RestrictPublicBuckets=true active, but private org-scoped VPC-Endpoint Access Point "
            "delegation is NOT classified as public access."
        )
    else:
        bpa_notes.append("BPA active; private authenticated principals subject to Bucket Policy.")

    # 2. Object Ownership / ACL evaluation
    if object_ownership == "BucketOwnerEnforced":
        acl_notes = (
            f"ObjectOwnership=BucketOwnerEnforced: requested ACL '{acl_header}' is ignored; "
            "ACLs cannot grant or restrict access."
        )
    else:
        acl_notes = f"ObjectOwnership={object_ownership}: ACL '{acl_header}' evaluated."

    # 3. Bucket Policy evaluation
    bucket_resource = f"arn:aws:s3:::{bucket_name}/{object_key.lstrip('/')}"
    bp_res = _eval_policy_doc(bucket_policy, principal_arn, action, bucket_resource, ctx)

    # 4. Access Point Policy evaluation (if routed through an Access Point)
    ap_res = None
    if via_access_point and ap_policy is not None:
        ap_resource = f"{via_access_point}/object/{object_key.lstrip('/')}"
        ap_res = _eval_policy_doc(ap_policy, principal_arn, action, ap_resource, ctx)
        if ap_network_origin == "VPC" and not source_vpce.strip():
            ap_res["explicit_deny"].append("APNetworkOriginVPCEnforced")

    # Combine decision: Explicit Deny overrides -> BPA blocks public -> requires Allow in BOTH Bucket & AP when using AP
    if bpa_blocked:
        decision = "DENY"
        reason = "Blocked by S3 Block Public Access."
    elif bp_res["explicit_deny"] or (ap_res and ap_res["explicit_deny"]):
        decision = "DENY"
        denies = bp_res["explicit_deny"] + (ap_res["explicit_deny"] if ap_res else [])
        reason = f"Explicit Deny triggered: {', '.join(denies)}."
    elif via_access_point:
        if ap_res is None:
            decision = "DENY"
            reason = "Unknown or detached Access Point ARN."
        elif bp_res["explicit_allow"] and ap_res["explicit_allow"]:
            decision = "ALLOW"
            reason = (
                f"Allowed via Access Point delegation: Bucket Policy ({', '.join(bp_res['explicit_allow'])}) "
                f"delegated to Access Point Policy ({', '.join(ap_res['explicit_allow'])})."
            )
        else:
            decision = "DENY"
            reason = "Implicit Deny: Access Point requests require matching Allow in BOTH Bucket Policy and AP Policy."
    else:
        if bp_res["explicit_allow"]:
            decision = "ALLOW"
            reason = f"Allowed directly by Bucket Policy ({', '.join(bp_res['explicit_allow'])})."
        else:
            decision = "DENY"
            reason = "Implicit Deny: Direct bucket request not permitted by Bucket Policy."

    return {
        "decision": decision,
        "reason": reason,
        "bpa_evaluation": {
            "config": bpa_config,
            "blocked": bpa_blocked,
            "notes": bpa_notes,
        },
        "acl_evaluation": {
            "object_ownership": object_ownership,
            "requested_acl": acl_header,
            "notes": acl_notes,
        },
        "bucket_policy_evaluation": bp_res,
        "access_point_evaluation": ap_res,
        "effective_context": ctx,
    }


def parse_policy_json(raw: str) -> Dict[str, Any]:
    return json.loads(raw)
