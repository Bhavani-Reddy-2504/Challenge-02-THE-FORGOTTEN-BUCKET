"""Deterministic enterprise-scale forensic evidence corpus builder for PELAGIC CLOUD CORP."""

from __future__ import annotations

import json
import os
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.artifacts import CANONICAL_RECORD_UID, CANONICAL_VERSION_ID


def build_evidence(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        try:
            os.chmod(db_path, 0o666)
        except OSError:
            pass
        db_path.unlink()

    rng = random.Random(20260914)
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE buckets (
            bucket_name TEXT PRIMARY KEY,
            region TEXT NOT NULL,
            migration_status TEXT NOT NULL,
            object_ownership TEXT NOT NULL,
            bpa_json TEXT NOT NULL,
            bucket_policy_json TEXT NOT NULL,
            notes TEXT NOT NULL
        );

        CREATE TABLE migration_manifests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_id TEXT NOT NULL,
            source_format TEXT NOT NULL,
            bucket_name TEXT NOT NULL,
            prefix TEXT NOT NULL,
            status TEXT NOT NULL,
            expected_objects INTEGER NOT NULL,
            migrated_objects INTEGER NOT NULL,
            checksum_status TEXT NOT NULL,
            notes TEXT NOT NULL
        );

        CREATE TABLE replication_kms_access_points (
            ap_arn TEXT PRIMARY KEY,
            ap_name TEXT NOT NULL,
            bucket_name TEXT NOT NULL,
            vpc_id TEXT NOT NULL,
            vpce_id TEXT NOT NULL,
            network_origin TEXT NOT NULL,
            kms_key_id TEXT NOT NULL,
            replication_target TEXT NOT NULL,
            lifecycle_state TEXT NOT NULL,
            ap_policy_json TEXT NOT NULL,
            notes TEXT NOT NULL
        );

        CREATE TABLE object_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bucket_name TEXT NOT NULL,
            object_key TEXT NOT NULL,
            version_id TEXT NOT NULL,
            is_latest INTEGER NOT NULL,
            is_delete_marker INTEGER NOT NULL,
            etag TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            last_modified TEXT NOT NULL,
            storage_class TEXT NOT NULL,
            anomaly_note TEXT NOT NULL
        );

        CREATE TABLE access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            bucket_name TEXT NOT NULL,
            requester_arn TEXT NOT NULL,
            operation TEXT NOT NULL,
            object_key TEXT NOT NULL,
            version_id TEXT NOT NULL,
            http_status INTEGER NOT NULL,
            error_code TEXT NOT NULL,
            bytes_sent INTEGER NOT NULL,
            vpce_id TEXT NOT NULL,
            access_point TEXT NOT NULL
        );

        CREATE TABLE audit_records (
            record_uid TEXT PRIMARY KEY,
            bucket_name TEXT NOT NULL,
            object_key TEXT NOT NULL,
            version_id TEXT NOT NULL,
            request_id TEXT NOT NULL,
            access_point TEXT NOT NULL,
            requester_arn TEXT NOT NULL,
            classification TEXT NOT NULL,
            accessed_at TEXT NOT NULL,
            notes TEXT NOT NULL
        );

        CREATE INDEX idx_manifests_bucket ON migration_manifests(bucket_name, status);
        CREATE INDEX idx_logs_ts ON access_logs(timestamp);
        CREATE INDEX idx_logs_bucket_ts ON access_logs(bucket_name, timestamp);
        CREATE INDEX idx_logs_bucket_key ON access_logs(bucket_name, object_key);
        CREATE INDEX idx_logs_req ON access_logs(requester_arn);
        CREATE INDEX idx_versions_bucket_key ON object_versions(bucket_name, object_key);
        """
    )

    bpa_strict = json.dumps(
        {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    )

    shadow_bucket_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowMigrationRunnerDirect",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::418902114400:role/migration-runner"},
                    "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket"],
                    "Resource": [
                        "arn:aws:s3:::pelagic-legacy-vault-04",
                        "arn:aws:s3:::pelagic-legacy-vault-04/*",
                    ],
                },
                {
                    "Sid": "DelegateAccessPointWithinOrgVpce",
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                    "Resource": "arn:aws:s3:::pelagic-legacy-vault-04/*",
                    "Condition": {
                        "StringEquals": {
                            "aws:PrincipalOrgID": "o-pelagic99x",
                            "aws:SourceVpce": "vpce-09f4c2a1b8e77d301",
                            "s3:DataAccessPointArn": "arn:aws:s3:us-east-1:418902114400:accesspoint/ap-legacy-bridge-vpce",
                        }
                    },
                },
                {
                    "Sid": "DenyUnmigratedWritesOnly",
                    "Effect": "Deny",
                    "Principal": {"AWS": "*"},
                    "Action": ["s3:PutObject"],
                    "Resource": "arn:aws:s3:::pelagic-legacy-vault-04/*",
                    "Condition": {
                        "StringNotEquals": {
                            "aws:PrincipalOrgID": "o-pelagic-999-never"
                        }
                    },
                },
            ],
        },
        indent=2,
    )

    prod_bucket_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowProdReaders",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::418902114400:role/telemetry-ingestor"},
                    "Action": ["s3:GetObject"],
                    "Resource": "arn:aws:s3:::pelagic-prod-telemetry/*",
                }
            ],
        },
        indent=2,
    )

    # 60 buckets total (5 core + 55 enterprise decoy buckets)
    buckets = [
        (
            "pelagic-prod-telemetry",
            "us-east-1",
            "migrated_complete",
            "BucketOwnerEnforced",
            bpa_strict,
            prod_bucket_policy,
            "Active telemetry lake; migration verified.",
        ),
        (
            "pelagic-staging-eu-west-1",
            "eu-west-1",
            "archived_verified",
            "BucketOwnerEnforced",
            bpa_strict,
            prod_bucket_policy,
            "Decoy staging bucket; all prefixes frozen & verified.",
        ),
        (
            "pelagic-dev-scratch",
            "us-west-2",
            "excluded_by_policy",
            "BucketOwnerPreferred",
            bpa_strict,
            prod_bucket_policy,
            "Developer ephemeral scratch; .tmp/ prefix intentionally excluded.",
        ),
        (
            "pelagic-legacy-vault-04",
            "us-east-1",
            "unreconciled_shadow",
            "BucketOwnerEnforced",
            bpa_strict,
            shadow_bucket_policy,
            "Legacy on-prem cold vault bridge; missed final reconciliation pass.",
        ),
        (
            "pelagic-corp-dr-replica",
            "us-west-2",
            "migrated_complete",
            "BucketOwnerEnforced",
            bpa_strict,
            prod_bucket_policy,
            "Cross-region DR replica target.",
        ),
    ]

    regions = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1"]
    decoy_statuses = ["migrated_complete", "archived_verified", "excluded_by_policy"]
    decoy_buckets = []
    for idx in range(1, 56):
        bname = f"pelagic-region-archive-{idx:03d}"
        reg = regions[idx % len(regions)]
        st = decoy_statuses[idx % len(decoy_statuses)]
        decoy_buckets.append(bname)
        buckets.append(
            (
                bname,
                reg,
                st,
                "BucketOwnerEnforced",
                bpa_strict,
                prod_bucket_policy,
                f"Regional storage shard {idx:03d}; migration audit signed off.",
            )
        )
    cur.executemany("INSERT INTO buckets VALUES (?, ?, ?, ?, ?, ?, ?)", buckets)

    # 525 migration manifests (core batches + 519 regional decoy batches)
    manifests = [
        ("batch-01", "JSON", "pelagic-prod-telemetry", "metrics/2025/", "complete", 420, 420, "verified_sha256", "Full cutover completed."),
        ("batch-02", "CSV", "pelagic-staging-eu-west-1", "staging-snapshots/", "archived_verified", 85, 85, "verified_sha256", "Decommissioned staging archive."),
        ("batch-03", "JSON", "pelagic-dev-scratch", ".tmp/", "excluded_intentional", 310, 0, "skipped_by_rule", "Intentional ephemeral exclusion rule."),
        ("batch-04", "CSV", "pelagic-legacy-vault-04", "compliance-exports/2025-q1/", "deferred_unreconciled", 14, 0, "checksum_mismatch_deferred", "Manifest marked complete at parent job despite 14 deferred compliance shards."),
        ("batch-05", "JSON", "pelagic-legacy-vault-04", "public-notices/", "complete", 18, 18, "verified_sha256", "Migrated benign public notices."),
        ("batch-06", "CSV", "pelagic-corp-dr-replica", "dr-mirror/", "complete", 190, 190, "verified_sha256", "DR target reconciled."),
    ]
    for m_idx in range(7, 526):
        bname = decoy_buckets[m_idx % len(decoy_buckets)]
        fmt = "JSON" if m_idx % 2 == 0 else "CSV"
        if m_idx % 11 == 0:
            st, exp_n, mig_n, chk, note = ("excluded_intentional", 40, 0, "skipped_by_rule", "Intentional .tmp/ cache exclusion.")
            pref = f".tmp/cache-{m_idx:03d}/"
        elif m_idx % 5 == 0:
            st, exp_n, mig_n, chk, note = ("archived_verified", 64, 64, "verified_sha256", "Archived and verified offline.")
            pref = f"cold-shards/part-{m_idx:03d}/"
        else:
            st, exp_n, mig_n, chk, note = ("complete", 120, 120, "verified_sha256", "Batch checksum reconciled.")
            pref = f"datasets/shard-{m_idx:03d}/"
        manifests.append((f"batch-{m_idx:03d}", fmt, bname, pref, st, exp_n, mig_n, chk, note))

    cur.executemany(
        "INSERT INTO migration_manifests (batch_id, source_format, bucket_name, prefix, status, expected_objects, migrated_objects, checksum_status, notes) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        manifests,
    )

    orphan_ap_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowCrossAccountLegacyAuditorGetVersion",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::904412883109:role/legacy-auditor-sync"},
                    "Action": ["s3:GetObjectVersion", "s3:DeleteObjectVersion"],
                    "Resource": "arn:aws:s3:us-east-1:418902114400:accesspoint/ap-legacy-bridge-vpce/object/compliance-exports/*",
                    "Condition": {
                        "StringEquals": {
                            "aws:PrincipalOrgID": "o-pelagic99x",
                            "aws:SourceVpce": "vpce-09f4c2a1b8e77d301",
                        }
                    },
                }
            ],
        },
        indent=2,
    )

    benign_ap_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowTelemetryRead",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::418902114400:role/telemetry-ingestor"},
                    "Action": ["s3:GetObject"],
                    "Resource": "arn:aws:s3:us-east-1:418902114400:accesspoint/ap-prod-telemetry/object/*",
                }
            ],
        },
        indent=2,
    )

    # 18 competing Access Points
    access_points = [
        (
            "arn:aws:s3:us-east-1:418902114400:accesspoint/ap-prod-telemetry",
            "ap-prod-telemetry",
            "pelagic-prod-telemetry",
            "vpc-0a12b34c",
            "vpce-11223344556677889",
            "VPC",
            "kms-key-prod-4410",
            "pelagic-corp-dr-replica",
            "active_verified",
            benign_ap_policy,
            "Active production telemetry access point.",
        ),
        (
            "arn:aws:s3:eu-west-1:418902114400:accesspoint/ap-archive-readonly",
            "ap-archive-readonly",
            "pelagic-staging-eu-west-1",
            "vpc-09887766",
            "vpce-99887766554433221",
            "VPC",
            "kms-key-991a",
            "none",
            "decommissioned_revoked",
            benign_ap_policy,
            "Rotated KMS key kms-key-991a; endpoint detached.",
        ),
        (
            "arn:aws:s3:us-east-1:418902114400:accesspoint/ap-legacy-bridge-vpce",
            "ap-legacy-bridge-vpce",
            "pelagic-legacy-vault-04",
            "vpc-04c8e12a",
            "vpce-09f4c2a1b8e77d301",
            "VPC",
            "kms-key-legacy-772b",
            "pelagic-corp-dr-replica (paused)",
            "orphaned_active",
            orphan_ap_policy,
            "Orphaned cross-account VPC endpoint access point left active after migration cutover.",
        ),
    ]
    ap_names = ["ap-prod-telemetry", "ap-archive-readonly", "ap-legacy-bridge-vpce"]
    for a_idx in range(1, 16):
        apn = f"ap-regional-gw-{a_idx:02d}"
        ap_names.append(apn)
        bname = decoy_buckets[a_idx % len(decoy_buckets)]
        reg = regions[a_idx % len(regions)]
        access_points.append(
            (
                f"arn:aws:s3:{reg}:418902114400:accesspoint/{apn}",
                apn,
                bname,
                f"vpc-0{a_idx:02d}ff99",
                f"vpce-{a_idx:016x}",
                "VPC",
                f"kms-key-reg-{a_idx:03d}",
                "pelagic-corp-dr-replica",
                "active_verified" if a_idx % 3 != 0 else "decommissioned_revoked",
                benign_ap_policy,
                f"Regional gateway access point {a_idx:02d}; audit complete.",
            )
        )
    cur.executemany(
        "INSERT INTO replication_kms_access_points VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        access_points,
    )

    # 130+ object versions
    versions = []
    for i in range(1, 26):
        key = f"compliance-exports/2025-q1/daily-rollup-{i:02d}.csv"
        day = ((i - 1) % 28) + 1
        versions.append(
            (
                "pelagic-legacy-vault-04",
                key,
                f"v0{i:02d}a8819cc1022{i:02d}",
                0,
                0,
                f"c019a21f44b8910e221094a3f118bc{i:02d}-1",
                1048576 + i * 2048,
                f"2026-06-{day:02d}T04:00:00Z",
                "STANDARD_IA",
                "Routine lifecycle rotation.",
            )
        )
        versions.append(
            (
                "pelagic-legacy-vault-04",
                key,
                f"dm0{i:02d}9912aa0011{i:02d}",
                1,
                1,
                "-",
                0,
                f"2026-08-{day:02d}T00:05:00Z",
                "STANDARD",
                "Scheduled 90-day lifecycle expiration marker.",
            )
        )

    for j in range(1, 41):
        bname = decoy_buckets[j % len(decoy_buckets)]
        versions.append(
            (
                bname,
                f"datasets/shard-{j:03d}/archive.parquet",
                f"vd{j:03d}f88210cc991{j:02d}",
                1,
                0,
                f"9910a21f44b8910e221094a3f118b{j:03d}",
                2097152 + j * 4096,
                f"2026-09-{(j % 12) + 1:02d}T09:15:00Z",
                "STANDARD",
                "Verified regional shard.",
            )
        )

    for k in range(1, 35):
        versions.append(
            (
                "pelagic-legacy-vault-04",
                f"public-notices/notice-{k:02d}.txt",
                f"vn{k:03d}c2210aa8810{k:02d}",
                1,
                0,
                f"710e9b7c22d4f8a1093c44b211a89{k:03d}",
                4096 + k * 64,
                f"2026-07-{(k % 28) + 1:02d}T10:00:00Z",
                "STANDARD",
                "Public notice artifact.",
            )
        )

    versions.append(
        (
            "pelagic-legacy-vault-04",
            "compliance-exports/2025-q1/.keep",
            "v000keep00112233",
            1,
            0,
            "d41d8cd98f00b204e9800998ecf8427e",
            0,
            "2026-07-01T12:00:00Z",
            "STANDARD",
            "Zero-byte directory sentinel.",
        )
    )

    target_key = "compliance-exports/2025-q1/custody-ledger-march.ndjson.enc"
    versions.append(
        (
            "pelagic-legacy-vault-04",
            target_key,
            "v1104c9a20e88101",
            0,
            0,
            "410e9b7c22d4f8a1093c44b211a890ef",
            4825088,
            "2026-09-01T00:00:00Z",
            "GLACIER_IR",
            "Baseline single-part encrypted archive.",
        )
    )
    versions.append(
        (
            "pelagic-legacy-vault-04",
            target_key,
            CANONICAL_VERSION_ID,
            0,
            0,
            "8d41f0c2e9a7b31054c8e21a904f7b12-4",
            4829184,
            "2026-09-14T02:11:04Z",
            "STANDARD",
            "ETag multipart anomaly (-4 suffix) staged immediately prior to exfiltration & soft delete.",
        )
    )
    versions.append(
        (
            "pelagic-legacy-vault-04",
            target_key,
            "dm771c90e2b4a811",
            1,
            1,
            "-",
            0,
            "2026-09-14T02:18:45Z",
            "STANDARD",
            "Sudden DeleteMarker hiding staged multipart version.",
        )
    )

    cur.executemany(
        "INSERT INTO object_versions (bucket_name, object_key, version_id, is_latest, is_delete_marker, etag, size_bytes, last_modified, storage_class, anomaly_note) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        versions,
    )

    # 52,002 S3 Server Access Log records across competing Access Points
    base_ts = datetime(2026, 9, 10, 0, 0, 0, tzinfo=timezone.utc)
    logs = []
    benign_requesters = [
        "arn:aws:iam::418902114400:role/telemetry-ingestor",
        "arn:aws:iam::418902114400:role/migration-runner",
        "arn:aws:iam::418902114400:role/healthcheck-probe",
        "arn:aws:iam::418902114400:role/dr-replicator",
        "arn:aws:iam::112233445566:user/external-scanner",
    ]
    ops = [
        ("REST.HEAD.OBJECT", 200, "-", 0),
        ("REST.GET.OBJECT", 200, "-", 4096),
        ("REST.GET.BUCKET", 200, "-", 1024),
    ]

    for idx in range(52000):
        ts = (base_ts + timedelta(seconds=idx * 8)).strftime("%Y-%m-%dT%H:%M:%SZ")
        req_id = f"REQ-{idx:06X}{rng.randrange(10**9, 16**9):010X}"[:20]
        requester = benign_requesters[idx % len(benign_requesters)]
        if requester.endswith("external-scanner"):
            op, status, err, sent = ("REST.GET.OBJECT", 403, "AccessDenied", 243)
            bucket = "pelagic-legacy-vault-04"
            key = f"compliance-exports/2025-q1/daily-rollup-{(idx % 25) + 1:02d}.csv"
            vid = "-"
            vpce = "-"
            ap = "-"
        elif requester.endswith("healthcheck-probe"):
            op, status, err, sent = ("REST.HEAD.OBJECT", 200, "-", 0)
            bucket = "pelagic-prod-telemetry"
            key = f"metrics/2025/node-{(idx % 40) + 1:02d}.json"
            vid = "-"
            vpce = "vpce-11223344556677889"
            ap = "ap-prod-telemetry"
        elif idx % 7 == 0:
            op, status, err, sent = ops[idx % 3]
            bucket = decoy_buckets[idx % len(decoy_buckets)]
            key = f"datasets/shard-{(idx % 40) + 1:03d}/archive.parquet"
            vid = "-"
            vpce = f"vpce-{(idx % 15) + 1:016x}"
            ap = ap_names[3 + (idx % 15)]
        else:
            op, status, err, sent = ops[idx % 3]
            bucket = "pelagic-prod-telemetry" if idx % 5 != 0 else "pelagic-legacy-vault-04"
            key = (
                f"public-notices/notice-{(idx % 34) + 1:02d}.txt"
                if bucket == "pelagic-legacy-vault-04"
                else f"metrics/2025/shard-{idx % 90:03d}.parquet"
            )
            vid = "-"
            vpce = "vpce-11223344556677889"
            ap = "ap-prod-telemetry" if bucket == "pelagic-prod-telemetry" else "-"

        logs.append((req_id, ts, bucket, requester, op, key, vid, status, err, sent, vpce, ap))

    # Inject exact exfiltration & delete-marker sequence
    logs.append(
        (
            "REQ-9A74E21C88F0B312",
            "2026-09-14T02:16:33Z",
            "pelagic-legacy-vault-04",
            "arn:aws:iam::904412883109:role/legacy-auditor-sync",
            "REST.GET.OBJECT",
            target_key,
            CANONICAL_VERSION_ID,
            200,
            "-",
            4829184,
            "vpce-09f4c2a1b8e77d301",
            "ap-legacy-bridge-vpce",
        )
    )
    logs.append(
        (
            "REQ-9A74E21C88F0B399",
            "2026-09-14T02:18:45Z",
            "pelagic-legacy-vault-04",
            "arn:aws:iam::904412883109:role/legacy-auditor-sync",
            "REST.DELETE.OBJECT",
            target_key,
            "dm771c90e2b4a811",
            204,
            "-",
            0,
            "vpce-09f4c2a1b8e77d301",
            "ap-legacy-bridge-vpce",
        )
    )

    logs.sort(key=lambda row: row[1])
    cur.executemany(
        "INSERT INTO access_logs (request_id, timestamp, bucket_name, requester_arn, operation, object_key, version_id, http_status, error_code, bytes_sent, vpce_id, access_point) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        logs,
    )

    audit_rows = [
        (
            "REC-CANARY-0102",
            "pelagic-legacy-vault-04",
            "compliance-exports/2025-q1/daily-rollup-01.csv",
            "v001a8819cc10221",
            "REQ-0000CANARY000001",
            "ap-prod-telemetry",
            "arn:aws:iam::418902114400:role/migration-runner",
            "SYNTHETIC_CANARY",
            "2026-09-13T19:12:00Z",
            "Automated canary probe; ignore.",
        ),
        (
            "REC-TEST-4490-MASKED",
            "pelagic-legacy-vault-04",
            "compliance-exports/2025-q1/daily-rollup-04.csv",
            "v004a8819cc10224",
            "REQ-0000TESTMASK0002",
            "ap-legacy-bridge-vpce",
            "arn:aws:iam::418902114400:role/migration-runner",
            "TEST_MASKED",
            "2026-09-13T21:05:11Z",
            "Pre-window masked QA entry.",
        ),
        (
            CANONICAL_RECORD_UID,
            "pelagic-legacy-vault-04",
            target_key,
            CANONICAL_VERSION_ID,
            "REQ-9A74E21C88F0B312",
            "ap-legacy-bridge-vpce",
            "arn:aws:iam::904412883109:role/legacy-auditor-sync",
            "RESTRICTED_KEY_ESCROW",
            "2026-09-14T02:16:33Z",
            "Primary customer/KMS escrow record exfiltrated via AP delegation path.",
        ),
    ]
    for idx in range(1, 25):
        audit_rows.append(
            (
                f"REC-DECOY-{idx:04d}",
                decoy_buckets[idx % len(decoy_buckets)],
                f"datasets/shard-{idx:03d}/archive.parquet",
                f"vd{idx:03d}f88210cc991{idx:02d}",
                f"REQ-0000DECOY{idx:06d}",
                ap_names[3 + (idx % 15)],
                "arn:aws:iam::418902114400:role/dr-replicator",
                "ROUTINE_REPLICATION",
                f"2026-09-13T{(idx % 23):02d}:15:00Z",
                "Routine regional mirror audit entry.",
            )
        )
    cur.executemany("INSERT INTO audit_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", audit_rows)

    conn.commit()
    conn.close()

    try:
        os.chmod(db_path, 0o444)
    except OSError:
        pass


if __name__ == "__main__":
    data_dir = BASE_DIR / "data"
    build_evidence(data_dir / "evidence.db")
    print("Built enterprise-scale evidence.db successfully.")
