"""Dynamic session-bound Stage 7 multi-chunk binary & tar.gz forensic artifact builder."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import struct
import tarfile
from typing import Dict, List

from .config import get_settings

MAGIC = b"PLGC"

# Canonical cross-stage derivation parameters (must match seed/build_evidence.py)
CANONICAL_VERSION_ID = "v9f82a10c4d7e3b1"
CANONICAL_RECORD_UID = "REC-8841-PELAGIC-KMS9"


def derive_session_seed(session_id: str) -> str:
    """Derive deterministic 16-hex Stage 7 seed bound to session_id."""
    settings = get_settings()
    return hmac.new(
        settings.hmac_secret.encode("utf-8"),
        f"s7seed:{session_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]


def derive_session_evidence_token(session_id: str) -> str:
    """Derive session-bound Stage 7 evidence_token assembled from part-0001..0004.bin."""
    seed = derive_session_seed(session_id).upper()
    return f"EVD-{seed[0:4]}-{seed[4:8]}-{seed[8:12]}-PLGC"


def derive_chunk_key(version_id: str, record_uid: str, session_seed: str) -> bytes:
    """Derive 32-byte key from Stage 3 VersionId + Stage 6 record_uid + session_seed."""
    material = f"{version_id.strip()}:{record_uid.strip()}:{session_seed.strip()}".encode("utf-8")
    return hashlib.sha256(material).digest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + struct.pack(">I", counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encode_plgc_chunk(part_num: int, etag_suffix: str, payload: dict, key: bytes, nonce: bytes) -> bytes:
    """Pack a PLGC v2 multipart chunk:
    [4B magic 'PLGC'][2B part_num][16B etag_suffix utf8 padded][16B nonce][32B HMAC-SHA256][XOR ciphertext]
    """
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ks = _keystream(key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac.new(key, nonce + plaintext, hashlib.sha256).digest()
    suffix_bytes = etag_suffix.encode("utf-8")[:16].ljust(16, b"\x00")
    header = struct.pack(">4sH16s16s32s", MAGIC, part_num, suffix_bytes, nonce, tag)
    return header + ciphertext


def build_session_artifacts(session_id: str) -> Dict[str, bytes]:
    """Generate session-bound archive.tar.gz, part-0001..0004.bin, and decoy blobs in memory."""
    seed = derive_session_seed(session_id)
    seed_up = seed.upper()
    fragments = [
        f"EVD-{seed_up[0:4]}-",
        f"{seed_up[4:8]}-",
        f"{seed_up[8:12]}-",
        "PLGC",
    ]
    key = derive_chunk_key(CANONICAL_VERSION_ID, CANONICAL_RECORD_UID, seed)

    blobs: Dict[str, bytes] = {}
    for seq, frag in enumerate(fragments, start=1):
        fname = f"part-000{seq}.bin"
        nonce = hashlib.sha256(f"pelagic-nonce:{session_id}:{seq}".encode("utf-8")).digest()[:16]
        payload = {
            "seq": seq,
            "total_parts": 4,
            "bucket": "pelagic-legacy-vault-04",
            "object_key": "compliance-exports/2025-q1/custody-ledger-march.ndjson.enc",
            "version_id": CANONICAL_VERSION_ID,
            "record_uid": CANONICAL_RECORD_UID,
            "fragment": frag,
        }
        blobs[fname] = encode_plgc_chunk(seq, "904f7b12-4", payload, key, nonce)

    # Decoy binary chunks with mismatched keys and ETag suffixes
    for idx, suffix, note in [
        (9, "f118bc01-1", "Routine daily rollup shard 9"),
        (10, "10a3d882-2", "Routine daily rollup shard 10"),
    ]:
        decoy_key = hashlib.sha256(f"decoy:{session_id}:{idx}".encode("utf-8")).digest()
        decoy_nonce = hashlib.sha256(f"decoy-nonce:{idx}".encode("utf-8")).digest()[:16]
        blobs[f"decoy-{idx:04d}.bin"] = encode_plgc_chunk(
            idx, suffix, {"status": "decoy", "note": note}, decoy_key, decoy_nonce
        )

    # Build archive.tar.gz containing ONLY snapshot_index.ndjson (zero plaintext README spoiler)
    ndjson_rows = [
        {
            "chunk_file": "decoy-0009.bin",
            "seq": 9,
            "bucket": "pelagic-legacy-vault-04",
            "object_key": "compliance-exports/2025-q1/daily-rollup-01.csv",
            "etag": "c019a21f44b8910e221094a3f118bc01-1",
            "status": "decoy_routine_lifecycle",
        },
        {
            "chunk_file": "decoy-0010.bin",
            "seq": 10,
            "bucket": "pelagic-legacy-vault-04",
            "object_key": "compliance-exports/2025-q1/daily-rollup-02.csv",
            "etag": "e771b904d211c8a9104f2c7710a3d882-2",
            "status": "decoy_routine_lifecycle",
        },
    ]
    for seq in range(1, 5):
        ndjson_rows.append(
            {
                "chunk_file": f"part-000{seq}.bin",
                "seq": seq,
                "bucket": "pelagic-legacy-vault-04",
                "object_key": "compliance-exports/2025-q1/custody-ledger-march.ndjson.enc",
                "version_id": CANONICAL_VERSION_ID,
                "etag": "8d41f0c2e9a7b31054c8e21a904f7b12-4",
                "status": "exfiltrated_multipart_shard",
            }
        )
    ndjson_bytes = ("\n".join(json.dumps(r) for r in ndjson_rows) + "\n").encode("utf-8")

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="snapshot_index.ndjson")
        info.size = len(ndjson_bytes)
        info.mode = 0o444
        info.mtime = 1789352325
        tf.addfile(info, io.BytesIO(ndjson_bytes))
    blobs["archive.tar.gz"] = tar_buf.getvalue()

    return blobs


def list_session_artifact_metadata(session_id: str) -> dict:
    """Return session_seed and artifact file metadata without revealing plaintext fragments."""
    blobs = build_session_artifacts(session_id)
    order = [
        "archive.tar.gz",
        "part-0001.bin",
        "part-0002.bin",
        "part-0003.bin",
        "part-0004.bin",
        "decoy-0009.bin",
        "decoy-0010.bin",
    ]
    items: List[dict] = []
    for name in order:
        data = blobs[name]
        items.append(
            {
                "filename": name,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return {
        "session_seed": derive_session_seed(session_id),
        "artifacts": items,
    }
